"""
DNS Filtering Management API endpoints (`/api/v1/dns/*`).

Exposes safe REST endpoints for the React dashboard to inspect live DNS status,
enable/pause filtering, and trigger Pi-hole Gravity updates without exposing
Pi-hole credentials to the browser.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from app.integrations.pihole.base import DNSProvider
from app.integrations.pihole.client import pihole_adapter
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeError,
)
from app.schemas.dns import (
    DNSStatusResponse,
    DNSToggleRequest,
    GravityRefreshResponse,
)
from app.services.dns_service import DNSService

# Router for all DNS filtering control endpoints
# TODO (Authentication Stage): Protect all /dns routes with Admin JWT dependency
router = APIRouter(prefix="/dns", tags=["DNS Filtering"])


def get_dns_provider() -> DNSProvider:
    """FastAPI dependency returning the configured DNS engine adapter."""
    return pihole_adapter


def get_dns_service(provider: DNSProvider = Depends(get_dns_provider)) -> DNSService:
    """FastAPI dependency constructing `DNSService` with the active provider."""
    return DNSService(provider=provider)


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


@router.get(
    "/status",
    response_model=DNSStatusResponse,
    summary="Get live DNS filtering status and metrics",
)
async def get_dns_status(
    service: DNSService = Depends(get_dns_service),
) -> DNSStatusResponse:
    """Retrieve live Pi-hole blocking state and query/blocklist summary metrics."""
    try:
        return await service.get_status()
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.post(
    "/toggle",
    response_model=DNSStatusResponse,
    summary="Enable or pause DNS filtering",
)
async def toggle_dns_blocking(
    payload: DNSToggleRequest,
    service: DNSService = Depends(get_dns_service),
) -> DNSStatusResponse:
    """Enable DNS filtering or pause it (optionally for `duration_seconds`)."""
    try:
        return await service.set_blocking(
            enabled=payload.enabled,
            duration_seconds=payload.duration_seconds,
        )
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc


@router.post(
    "/gravity/refresh",
    response_model=GravityRefreshResponse,
    summary="Trigger Pi-hole Gravity blocklist update",
)
async def refresh_gravity(
    service: DNSService = Depends(get_dns_service),
) -> GravityRefreshResponse:
    """Trigger Pi-hole to re-download and compile active blocklists."""
    try:
        return await service.refresh_gravity()
    except PiholeError as exc:
        raise _map_pihole_error(exc) from exc
