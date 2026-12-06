"""
DNS Filtering Management API endpoints (`/api/v1/dns/*`).

Protected by administrator JWT authentication (`require_admin`). Exposes safe
REST endpoints to inspect Pi-hole health, live statistics, recent DNS queries,
enable/disable/pause filtering, trigger Gravity updates, and manage exact
block/allow domain rules while committing PostgreSQL audit logs safely.
"""

from datetime import datetime
import logging
from typing import Any, Dict, Optional, Union
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_admin
from app.core.network_validators import normalize_and_validate_ip
from app.db.session import get_db_session
from app.integrations.pihole.base import DNSProvider, DNSQueryRecord
from app.integrations.pihole.client import pihole_adapter
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeError,
)
from app.models.user import User
from app.repositories.audit_repo import record_audit_log
from app.schemas.dns import (
    DNSAttributedQueryListResponse,
    DNSDisableRequest,
    DNSHealthResponse,
    DNSQueryListResponse,
    DNSStatsResponse,
    DNSStatusResponse,
    DNSToggleRequest,
    DNSTopClientsResponse,
    DNSTopDomainsResponse,
    DomainRuleListResponse,
    DomainRuleRequest,
    DomainRuleResponse,
    GravityRefreshResponse,
    validate_domain_value,
)
from app.services.device_activity_service import DeviceActivityService
from app.services.device_exceptions import DeviceServiceError, DeviceValidationError
from app.services.dns_service import DNSService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/dns", tags=["DNS Filtering"])


def get_dns_provider(request: Request) -> DNSProvider:
    """
    FastAPI dependency returning the active DNS engine adapter (`DNSProvider`).

    Prefers an application-scoped adapter stored on
    `request.app.state.pihole_adapter` so isolated FastAPI instances own
    independent HTTP client pools, and falls back to the module-level
    `pihole_adapter` singleton when `app.state` has not been populated.
    """
    # Resolve app.state defensively without creating, caching, or mutating adapters
    app_state = getattr(getattr(request, "app", None), "state", None)
    scoped_adapter: Optional[DNSProvider] = getattr(app_state, "pihole_adapter", None)
    return scoped_adapter if scoped_adapter is not None else pihole_adapter


def get_dns_service(provider: DNSProvider = Depends(get_dns_provider)) -> DNSService:
    """FastAPI dependency constructing `DNSService` with the active provider."""
    return DNSService(provider=provider)


def get_dns_activity_service(
    session: AsyncSession = Depends(get_db_session),
    provider: DNSProvider = Depends(get_dns_provider),
) -> DeviceActivityService:
    """FastAPI dependency providing `DeviceActivityService` for optional query attribution."""
    return DeviceActivityService(session=session, provider=provider)


def _map_pihole_error(exc: PiholeError) -> HTTPException:
    """Translate internal Pi-hole exceptions into clear HTTP responses."""
    if isinstance(exc, PiholeAuthError):
        return HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Pi-hole authentication failed. Verify PIHOLE_API_PASSWORD in .env.",
        )
    if isinstance(exc, PiholeConnectionError):
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Pi-hole DNS engine API is currently unreachable.",
        )
    return HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail=str(exc),
    )


def _validate_path_domain(domain: str) -> str:
    """Validate domain names passed inside DELETE path parameters."""
    try:
        return validate_domain_value(domain)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc


def _validate_client_ip_filter(client_ip: Optional[str]) -> Optional[str]:
    """
    Validate and normalize an optional `client_ip` filter parameter.

    Reuses `normalize_and_validate_ip` so surrounding whitespace is stripped,
    IPv6 addresses are compressed consistently, and invalid or blank values are
    rejected explicitly with HTTP 422 before hitting the DNS service.
    """
    if client_ip is None:
        return None
    try:
        normalized_ip, _ = normalize_and_validate_ip(client_ip)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    return normalized_ip


def _validate_aware_datetime(
    value: Optional[datetime], field_name: str
) -> Optional[datetime]:
    """
    Validate that an optional datetime filter includes explicit timezone info.

    Preserves the caller's timezone-aware `datetime` instead of assuming local
    server time, and rejects naive datetimes with HTTP 422.
    """
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"{field_name} must be timezone-aware (UTC or explicit offset); "
                "naive datetimes are not allowed."
            ),
        )
    return value


async def _commit_dns_audit(
    session: AsyncSession,
    admin_user: User,
    action: str,
    target_type: str,
    target_id: str,
    details: Dict[str, Any],
) -> None:
    """Stage an audit row via `record_audit_log` and commit the session cleanly."""
    try:
        await record_audit_log(
            session=session,
            action=action,
            target_type=target_type,
            user_id=admin_user.id,
            target_id=target_id,
            details=details,
        )
        await session.commit()
    except Exception as exc:
        await session.rollback()
        logger.exception("Failed to commit DNS audit log '%s'.", action)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist audit record.",
        ) from exc


@router.get(
    "/health",
    response_model=DNSHealthResponse,
    summary="Check Pi-hole DNS engine API health",
)
async def get_dns_health(
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> DNSHealthResponse:
    """Verify whether FastAPI can reach and authenticate with Pi-hole."""
    return await service.get_health()


@router.get(
    "/status",
    response_model=DNSStatusResponse,
    summary="Get live DNS filtering status and summary",
)
async def get_dns_status(
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> DNSStatusResponse:
    """Retrieve live Pi-hole blocking state and query/blocklist summary metrics."""
    try:
        return await service.get_status()
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.get(
    "/stats",
    response_model=DNSStatsResponse,
    summary="Get detailed DNS query statistics",
)
async def get_dns_stats(
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> DNSStatsResponse:
    """Retrieve detailed query counts (total, blocked, allowed, forwarded, cached)."""
    try:
        return await service.get_stats()
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.get(
    "/top-domains",
    response_model=DNSTopDomainsResponse,
    summary="Get top permitted and blocked domains",
)
async def get_top_domains(
    count: int = Query(default=10, ge=1, le=100),
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> DNSTopDomainsResponse:
    """
    Retrieve top permitted and blocked queried domains from Pi-hole.

    Read-only administrative endpoint; does not record PostgreSQL `audit_logs`.
    """
    try:
        return await service.get_top_domains(count=count)
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.get(
    "/top-clients",
    response_model=DNSTopClientsResponse,
    summary="Get top clients ranked by total and blocked DNS queries",
)
async def get_top_clients(
    count: int = Query(default=10, ge=1, le=100),
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> DNSTopClientsResponse:
    """
    Retrieve top querying clients ranked by total and blocked queries from Pi-hole.

    Read-only administrative endpoint; does not record PostgreSQL `audit_logs`.
    """
    try:
        return await service.get_top_clients(count=count)
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.get(
    "/queries",
    response_model=Union[DNSAttributedQueryListResponse, DNSQueryListResponse],
    summary="List recent DNS queries from Pi-hole",
)
async def list_dns_queries(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    domain: Optional[str] = Query(default=None, max_length=253),
    query_status: Optional[str] = Query(default=None, alias="status", max_length=40),
    client_ip: Optional[str] = Query(default=None, max_length=64),
    from_ts: Optional[datetime] = Query(default=None),
    until_ts: Optional[datetime] = Query(default=None),
    cursor: Optional[int] = Query(default=None, ge=0),
    include_attribution: bool = Query(default=False),
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
    activity_service: DeviceActivityService = Depends(get_dns_activity_service),
) -> Union[DNSAttributedQueryListResponse, DNSQueryListResponse]:
    """
    Retrieve paginated recent DNS queries with optional filters and cursor metadata.

    Preserves exact legacy `DNSQueryListResponse` shape when `include_attribution=false`
    (default), and enriches queries via `DeviceActivityService` when `true`.
    """
    # Validate and normalize optional filter inputs explicitly at the API boundary.
    validated_client_ip = _validate_client_ip_filter(client_ip)
    validated_from_ts = _validate_aware_datetime(from_ts, "from_ts")
    validated_until_ts = _validate_aware_datetime(until_ts, "until_ts")
    if (
        validated_from_ts is not None
        and validated_until_ts is not None
        and validated_from_ts > validated_until_ts
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="from_ts must be earlier than or equal to until_ts.",
        )

    try:
        raw_page = await service.get_recent_queries(
            limit=limit,
            offset=offset,
            domain=domain,
            status=query_status,
            client_ip=validated_client_ip,
            from_ts=validated_from_ts,
            until_ts=validated_until_ts,
            cursor=cursor,
        )
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    # Fast backward-compatible path: touch neither PostgreSQL nor attribution fields.
    if not include_attribution:
        return raw_page

    # Convert DNSService entry DTOs back into DNSQueryRecord items for batch attribution.
    records = [
        DNSQueryRecord(
            query_id=item.query_id,
            timestamp=item.timestamp,
            domain=item.domain,
            query_type=item.query_type,
            status=item.status,
            client_ip=item.client_ip,
            client_name=item.client_name,
            reply_type=item.reply_type,
        )
        for item in raw_page.queries
    ]
    try:
        attributed = await activity_service.attribute_queries(records)
    except DeviceValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except DeviceServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        # Sanitize unexpected errors during attribution so internals never leak.
        logger.exception("Failed to attribute global DNS queries.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to enrich DNS queries with device attribution.",
        ) from exc

    return DNSAttributedQueryListResponse(
        queries=attributed,
        total_records=raw_page.total_records,
        filtered_records=raw_page.filtered_records,
        limit=raw_page.limit,
        offset=raw_page.offset,
        cursor=raw_page.cursor,
        earliest_timestamp=raw_page.earliest_timestamp,
    )


@router.post(
    "/enable",
    response_model=DNSStatusResponse,
    summary="Enable network-wide DNS filtering",
)
async def enable_dns_blocking(
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> DNSStatusResponse:
    """Enable DNS blocking in Pi-hole and record an audit log entry."""
    try:
        result = await service.set_blocking(enabled=True)
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.enable",
        target_type="dns_engine",
        target_id="pihole",
        details={"enabled": True},
    )
    return result


@router.post(
    "/disable",
    response_model=DNSStatusResponse,
    summary="Disable or temporarily pause DNS filtering",
)
async def disable_dns_blocking(
    payload: Optional[DNSDisableRequest] = Body(default=None),
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> DNSStatusResponse:
    """Disable DNS blocking indefinitely or for `duration_seconds`."""
    duration = payload.duration_seconds if payload else None
    try:
        result = await service.set_blocking(enabled=False, duration_seconds=duration)
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.disable",
        target_type="dns_engine",
        target_id="pihole",
        details={"enabled": False, "duration_seconds": duration},
    )
    return result


@router.post(
    "/toggle",
    response_model=DNSStatusResponse,
    summary="Enable or pause DNS filtering",
)
async def toggle_dns_blocking(
    payload: DNSToggleRequest,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> DNSStatusResponse:
    """Enable DNS filtering or pause it (optionally for `duration_seconds`)."""
    try:
        result = await service.set_blocking(
            enabled=payload.enabled,
            duration_seconds=payload.duration_seconds,
        )
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.toggle",
        target_type="dns_engine",
        target_id="pihole",
        details={
            "enabled": payload.enabled,
            "duration_seconds": payload.duration_seconds,
        },
    )
    return result


@router.post(
    "/gravity/refresh",
    response_model=GravityRefreshResponse,
    summary="Trigger Pi-hole Gravity blocklist update",
)
async def refresh_gravity(
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> GravityRefreshResponse:
    """Trigger Pi-hole to re-download and compile active blocklists."""
    try:
        result = await service.refresh_gravity()
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.gravity_refresh",
        target_type="dns_engine",
        target_id="pihole",
        details={"message": result.message},
    )
    return result


@router.get(
    "/domains/block",
    response_model=DomainRuleListResponse,
    summary="List custom exact blocked domains",
)
async def list_blocked_domains(
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> DomainRuleListResponse:
    """Return exact deny rules currently configured in Pi-hole."""
    try:
        return await service.list_domain_rules(rule_type="deny")
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.post(
    "/domains/block",
    response_model=DomainRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add an exact domain to the Pi-hole blocklist",
)
async def block_domain(
    payload: DomainRuleRequest,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> DomainRuleResponse:
    """Create an exact deny rule in Pi-hole and record an audit log entry."""
    try:
        rule = await service.add_domain_rule(
            domain=payload.domain,
            rule_type="deny",
            comment=payload.comment,
        )
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.domain_block",
        target_type="domain_rule",
        target_id=rule.domain,
        details={"rule_type": "deny", "comment": payload.comment},
    )
    return rule


@router.delete(
    "/domains/block/{domain}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove an exact domain from the Pi-hole blocklist",
)
async def unblock_domain(
    domain: str,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> Response:
    """Delete an exact deny rule from Pi-hole; returns 404 if rule does not exist."""
    clean_domain = _validate_path_domain(domain)
    try:
        removed = await service.remove_domain_rule(domain=clean_domain, rule_type="deny")
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Blocked domain rule '{clean_domain}' not found.",
        )

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.domain_unblock",
        target_type="domain_rule",
        target_id=clean_domain,
        details={"rule_type": "deny"},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/domains/allow",
    response_model=DomainRuleListResponse,
    summary="List custom exact allowed domains",
)
async def list_allowed_domains(
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> DomainRuleListResponse:
    """Return exact allowlist rules currently configured in Pi-hole."""
    try:
        return await service.list_domain_rules(rule_type="allow")
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.post(
    "/domains/allow",
    response_model=DomainRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add an exact domain to the Pi-hole allowlist",
)
async def allow_domain(
    payload: DomainRuleRequest,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> DomainRuleResponse:
    """Create an exact allowlist rule in Pi-hole and record an audit log entry."""
    try:
        rule = await service.add_domain_rule(
            domain=payload.domain,
            rule_type="allow",
            comment=payload.comment,
        )
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.domain_allow",
        target_type="domain_rule",
        target_id=rule.domain,
        details={"rule_type": "allow", "comment": payload.comment},
    )
    return rule


@router.delete(
    "/domains/allow/{domain}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove an exact domain from the Pi-hole allowlist",
)
async def unallow_domain(
    domain: str,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> Response:
    """Delete an exact allowlist rule from Pi-hole; returns 404 if absent."""
    clean_domain = _validate_path_domain(domain)
    try:
        removed = await service.remove_domain_rule(domain=clean_domain, rule_type="allow")
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc

    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Allowed domain rule '{clean_domain}' not found.",
        )

    await _commit_dns_audit(
        session=session,
        admin_user=admin_user,
        action="dns.domain_unallow",
        target_type="domain_rule",
        target_id=clean_domain,
        details={"rule_type": "allow"},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
