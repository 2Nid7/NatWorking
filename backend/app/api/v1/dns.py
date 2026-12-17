"""
DNS Filtering Management API endpoints (`/api/v1/dns/*`).

Protected by administrator JWT authentication (`require_admin`). Exposes safe
REST endpoints to inspect Pi-hole health, live statistics, recent DNS queries,
enable/disable/pause filtering, trigger Gravity updates, and manage exact
block/allow domain rules while committing PostgreSQL audit logs safely.
"""

from datetime import datetime
import logging
from typing import Any, Awaitable, Callable, Dict, Literal, Optional, TypeVar, Union
import uuid
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_admin
from app.core.network_validators import normalize_and_validate_ip
from app.db.session import get_db_session
from app.integrations.pihole.base import _UNSET, DNSProvider, DNSQueryRecord
from app.integrations.pihole.client import pihole_adapter
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeError,
    PiholeNotFoundError,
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
    DomainRuleUpdateRequest,
    FilterListDeleteRequest,
    FilterListListResponse,
    FilterListRequest,
    FilterListResponse,
    FilterListUpdateRequest,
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
    if isinstance(exc, PiholeNotFoundError):
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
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


_AUDIT_TARGET_ID_MAX_LEN = 120
_MutationResult = TypeVar("_MutationResult")


def _clamp_audit_target_id(raw_target_id: Optional[str]) -> Optional[str]:
    """Clamp `target_id` to `AuditLog.target_id` length (120 chars) safely."""
    if raw_target_id is None:
        return None
    return raw_target_id[:_AUDIT_TARGET_ID_MAX_LEN]


def _format_pihole_outcome_error(exc: PiholeError) -> Dict[str, Any]:
    """Build sanitized failure outcome metadata without exposing secrets or raw responses."""
    mapped = _map_pihole_error(exc)
    return {
        "error_type": type(exc).__name__,
        "http_status": mapped.status_code,
    }


async def _record_dns_outcome(
    session: AsyncSession,
    admin_id: uuid.UUID,
    action: str,
    target_type: str,
    target_id: Optional[str],
    intent_id: Optional[str],
    outcome: Literal["succeeded", "failed", "not_found"],
    outcome_details: Dict[str, Any],
) -> None:
    """
    Append an immutable outcome audit row in its own transaction.

    Failures are rolled back and logged safely without disturbing the already-
    committed audit intent row or masking the Pi-hole operation outcome.
    """
    payload: Dict[str, Any] = {
        **outcome_details,
        "phase": "outcome",
        "outcome": outcome,
    }
    if intent_id is not None:
        payload["intent_id"] = intent_id

    try:
        await record_audit_log(
            session=session,
            action=f"{action}.outcome",
            target_type=target_type,
            user_id=admin_id,
            target_id=_clamp_audit_target_id(target_id),
            details=payload,
        )
        await session.commit()
    except Exception:
        try:
            await session.rollback()
        except Exception:
            logger.exception(
                "Failed to roll back DNS audit outcome '%s.outcome' for intent '%s'.",
                action,
                intent_id,
            )
        else:
            logger.exception(
                "Failed to commit DNS audit outcome '%s.outcome' for intent '%s'.",
                action,
                intent_id,
            )


async def _execute_audited_pihole_mutation(
    session: AsyncSession,
    admin_user: User,
    action: str,
    target_type: str,
    target_id: str,
    intent_details: Dict[str, Any],
    operation: Callable[[], Awaitable[_MutationResult]],
    outcome_details_fn: Optional[Callable[[_MutationResult], Dict[str, Any]]] = None,
    resolved_target_id_fn: Optional[Callable[[_MutationResult], str]] = None,
    missing_detail: Optional[str] = None,
) -> _MutationResult:
    """
    Enforce audit-before-mutation for external Pi-hole write operations.

    Execution sequence:
        1. Stage and durably commit the audit-intent row in PostgreSQL.
        2. Abort with HTTP 500 before touching Pi-hole if intent persistence fails.
        3. Execute the external Pi-hole mutation via `operation()`.
        4. Record an append-only `.outcome` row (`succeeded`, `not_found`, or `failed`).
    """
    admin_id = admin_user.id
    safe_target_id = _clamp_audit_target_id(target_id)
    intent_payload: Dict[str, Any] = {**intent_details, "phase": "intent"}

    try:
        intent_entry = await record_audit_log(
            session=session,
            action=action,
            target_type=target_type,
            user_id=admin_id,
            target_id=safe_target_id,
            details=intent_payload,
        )
        raw_intent_id = getattr(intent_entry, "id", None)
        intent_id: Optional[str] = (
            str(raw_intent_id)
            if isinstance(raw_intent_id, (uuid.UUID, str, int))
            else None
        )
        await session.commit()
    except Exception as exc:
        try:
            await session.rollback()
        except Exception:
            logger.exception(
                "Failed to roll back failed DNS audit intent '%s'.", action
            )
        logger.exception("Failed to commit DNS audit intent '%s'.", action)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist audit record.",
        ) from exc

    try:
        result = await operation()
    except PiholeError as exc:
        mapped_exc = _map_pihole_error(exc)
        outcome_name: Literal["not_found", "failed"] = (
            "not_found" if isinstance(exc, PiholeNotFoundError) else "failed"
        )
        await _record_dns_outcome(
            session=session,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=safe_target_id,
            intent_id=intent_id,
            outcome=outcome_name,
            outcome_details=_format_pihole_outcome_error(exc),
        )
        raise mapped_exc from exc
    except ValueError as exc:
        await _record_dns_outcome(
            session=session,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=safe_target_id,
            intent_id=intent_id,
            outcome="failed",
            outcome_details={
                "error_type": type(exc).__name__,
                "http_status": status.HTTP_422_UNPROCESSABLE_CONTENT,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during Pi-hole operation '%s'.", action)
        await _record_dns_outcome(
            session=session,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=safe_target_id,
            intent_id=intent_id,
            outcome="failed",
            outcome_details={
                "error_type": type(exc).__name__,
                "http_status": status.HTTP_500_INTERNAL_SERVER_ERROR,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="DNS operation failed due to an unexpected internal error.",
        ) from exc

    if missing_detail is not None and result is False:
        await _record_dns_outcome(
            session=session,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=safe_target_id,
            intent_id=intent_id,
            outcome="not_found",
            outcome_details={"http_status": status.HTTP_404_NOT_FOUND},
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=missing_detail,
        )

    final_target_id = (
        _clamp_audit_target_id(resolved_target_id_fn(result))
        if resolved_target_id_fn is not None
        else safe_target_id
    )
    success_details = (
        outcome_details_fn(result) if outcome_details_fn is not None else {}
    )
    await _record_dns_outcome(
        session=session,
        admin_id=admin_id,
        action=action,
        target_type=target_type,
        target_id=final_target_id,
        intent_id=intent_id,
        outcome="succeeded",
        outcome_details=success_details,
    )
    return result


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
    """Persist audit intent, enable DNS blocking in Pi-hole, and record outcome."""
    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.enable",
        target_type="dns_engine",
        target_id="pihole",
        intent_details={"enabled": True},
        operation=lambda: service.set_blocking(enabled=True),
        outcome_details_fn=lambda res: {
            "enabled": res.enabled,
            "timer_seconds": res.timer_seconds,
        },
    )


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
    """Persist audit intent, pause/disable DNS blocking, and record outcome."""
    duration = payload.duration_seconds if payload else None
    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.disable",
        target_type="dns_engine",
        target_id="pihole",
        intent_details={"enabled": False, "duration_seconds": duration},
        operation=lambda: service.set_blocking(enabled=False, duration_seconds=duration),
        outcome_details_fn=lambda res: {
            "enabled": res.enabled,
            "timer_seconds": res.timer_seconds,
        },
    )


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
    """Persist audit intent, toggle DNS filtering, and record outcome."""
    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.toggle",
        target_type="dns_engine",
        target_id="pihole",
        intent_details={
            "enabled": payload.enabled,
            "duration_seconds": payload.duration_seconds,
        },
        operation=lambda: service.set_blocking(
            enabled=payload.enabled,
            duration_seconds=payload.duration_seconds,
        ),
        outcome_details_fn=lambda res: {
            "enabled": res.enabled,
            "timer_seconds": res.timer_seconds,
        },
    )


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
    """Persist audit intent, trigger Pi-hole Gravity compilation, and record outcome."""
    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.gravity_refresh",
        target_type="dns_engine",
        target_id="pihole",
        intent_details={},
        operation=service.refresh_gravity,
        outcome_details_fn=lambda res: {"message": res.message},
    )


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
    """Persist audit intent, create exact deny rule in Pi-hole, and record outcome."""
    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.domain_block",
        target_type="domain_rule",
        target_id=payload.domain,
        intent_details={
            "domain": payload.domain,
            "rule_type": "deny",
            "comment": payload.comment,
        },
        operation=lambda: service.add_domain_rule(
            domain=payload.domain,
            rule_type="deny",
            comment=payload.comment,
        ),
        resolved_target_id_fn=lambda rule: rule.domain,
        outcome_details_fn=lambda rule: {
            "domain": rule.domain,
            "rule_type": rule.rule_type,
            "enabled": rule.enabled,
        },
    )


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
    """Persist audit intent, delete exact deny rule from Pi-hole, and record outcome."""
    clean_domain = _validate_path_domain(domain)
    await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.domain_unblock",
        target_type="domain_rule",
        target_id=clean_domain,
        intent_details={"domain": clean_domain, "rule_type": "deny"},
        operation=lambda: service.remove_domain_rule(
            domain=clean_domain, rule_type="deny"
        ),
        missing_detail=f"Blocked domain rule '{clean_domain}' not found.",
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
    """Persist audit intent, create exact allowlist rule in Pi-hole, and record outcome."""
    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.domain_allow",
        target_type="domain_rule",
        target_id=payload.domain,
        intent_details={
            "domain": payload.domain,
            "rule_type": "allow",
            "comment": payload.comment,
        },
        operation=lambda: service.add_domain_rule(
            domain=payload.domain,
            rule_type="allow",
            comment=payload.comment,
        ),
        resolved_target_id_fn=lambda rule: rule.domain,
        outcome_details_fn=lambda rule: {
            "domain": rule.domain,
            "rule_type": rule.rule_type,
            "enabled": rule.enabled,
        },
    )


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
    """Persist audit intent, delete exact allowlist rule from Pi-hole, and record outcome."""
    clean_domain = _validate_path_domain(domain)
    await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.domain_unallow",
        target_type="domain_rule",
        target_id=clean_domain,
        intent_details={"domain": clean_domain, "rule_type": "allow"},
        operation=lambda: service.remove_domain_rule(
            domain=clean_domain, rule_type="allow"
        ),
        missing_detail=f"Allowed domain rule '{clean_domain}' not found.",
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.patch(
    "/domains/{rule_type}/{domain}",
    response_model=DomainRuleResponse,
    summary="Update an exact block or allow domain rule",
)
async def update_domain_rule(
    rule_type: Literal["block", "allow"],
    domain: str,
    payload: DomainRuleUpdateRequest,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> DomainRuleResponse:
    """
    Update `enabled` and/or `comment` for an existing exact Pi-hole domain rule.

    Distinguishes omitted fields from explicitly supplied values via
    `payload.model_fields_set` so unrequested fields remain intact.
    """
    clean_domain = _validate_path_domain(domain)
    provider_rule_type: Literal["allow", "deny"] = (
        "deny" if rule_type == "block" else "allow"
    )
    # Pass `_UNSET` when `comment` was omitted so the adapter preserves it.
    comment_arg: Any = (
        payload.comment if "comment" in payload.model_fields_set else _UNSET
    )
    enabled_arg: Optional[bool] = (
        payload.enabled if "enabled" in payload.model_fields_set else None
    )

    audit_details: Dict[str, Any] = {
        "domain": clean_domain,
        "rule_type": provider_rule_type,
    }
    if "enabled" in payload.model_fields_set:
        audit_details["enabled"] = payload.enabled
    if "comment" in payload.model_fields_set:
        audit_details["comment"] = payload.comment

    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.domain_update",
        target_type="domain_rule",
        target_id=clean_domain,
        intent_details=audit_details,
        operation=lambda: service.update_domain_rule(
            domain=clean_domain,
            rule_type=provider_rule_type,
            enabled=enabled_arg,
            comment=comment_arg,
        ),
        resolved_target_id_fn=lambda updated: updated.domain,
        outcome_details_fn=lambda updated: {
            "domain": updated.domain,
            "rule_type": updated.rule_type,
            "enabled": updated.enabled,
        },
    )


@router.get(
    "/lists",
    response_model=FilterListListResponse,
    summary="List Pi-hole blocklist and allowlist subscriptions",
)
async def list_filter_lists(
    list_type: Optional[Literal["allow", "block"]] = Query(default=None, alias="type"),
    _admin: User = Depends(require_admin),
    service: DNSService = Depends(get_dns_service),
) -> FilterListListResponse:
    """List Pi-hole filter list subscriptions, optionally filtered by `type`."""
    try:
        return await service.list_filter_lists(list_type=list_type)
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.post(
    "/lists",
    response_model=FilterListResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add a Pi-hole filter list subscription",
)
async def create_filter_list(
    payload: FilterListRequest,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> FilterListResponse:
    """Persist audit intent, subscribe Pi-hole to filter list, and record outcome."""
    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.list_create",
        target_type="filter_list",
        target_id=payload.address,
        intent_details={
            "address": payload.address,
            "type": payload.type,
            "groups": payload.groups,
            "enabled": payload.enabled,
            "comment": payload.comment,
        },
        operation=lambda: service.create_filter_list(
            address=payload.address,
            list_type=payload.type,
            groups=payload.groups,
            comment=payload.comment,
            enabled=payload.enabled,
        ),
        resolved_target_id_fn=lambda created: created.address,
        outcome_details_fn=lambda created: {
            "id": created.id,
            "address": created.address,
            "type": created.type,
            "groups": created.groups,
            "enabled": created.enabled,
        },
    )


@router.patch(
    "/lists",
    response_model=FilterListResponse,
    summary="Update an existing Pi-hole filter list subscription",
)
async def update_filter_list(
    payload: FilterListUpdateRequest,
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
) -> FilterListResponse:
    """
    Update an existing filter list subscription while preserving omitted fields.

    Accepts `address` and `type` in the JSON body so subscription URLs never pass
    through raw URL path segments.
    """
    comment_arg: Any = (
        payload.comment if "comment" in payload.model_fields_set else _UNSET
    )
    groups_arg = payload.groups if "groups" in payload.model_fields_set else None
    enabled_arg = payload.enabled if "enabled" in payload.model_fields_set else None

    audit_details: Dict[str, Any] = {
        "address": payload.address,
        "type": payload.type,
    }
    if "enabled" in payload.model_fields_set:
        audit_details["enabled"] = payload.enabled
    if "comment" in payload.model_fields_set:
        audit_details["comment"] = payload.comment
    if "groups" in payload.model_fields_set:
        audit_details["groups"] = payload.groups

    return await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.list_update",
        target_type="filter_list",
        target_id=payload.address,
        intent_details=audit_details,
        operation=lambda: service.update_filter_list(
            address=payload.address,
            list_type=payload.type,
            groups=groups_arg,
            comment=comment_arg,
            enabled=enabled_arg,
        ),
        resolved_target_id_fn=lambda updated: updated.address,
        outcome_details_fn=lambda updated: {
            "id": updated.id,
            "address": updated.address,
            "type": updated.type,
            "groups": updated.groups,
            "enabled": updated.enabled,
        },
    )


@router.delete(
    "/lists",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a Pi-hole filter list subscription",
)
async def delete_filter_list(
    admin_user: User = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
    service: DNSService = Depends(get_dns_service),
    payload: FilterListDeleteRequest = Body(...),
) -> Response:
    """Persist audit intent, delete filter list subscription from Pi-hole, and record outcome."""
    await _execute_audited_pihole_mutation(
        session=session,
        admin_user=admin_user,
        action="dns.list_delete",
        target_type="filter_list",
        target_id=payload.address,
        intent_details={"address": payload.address, "type": payload.type},
        operation=lambda: service.delete_filter_list(
            address=payload.address,
            list_type=payload.type,
        ),
        missing_detail=f"Filter {payload.type} list '{payload.address}' was not found.",
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
