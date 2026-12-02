"""
Read-only Host Network & Port 53 Preflight Diagnostics API (`/api/v1/network/*`).

Protected strictly by administrator JWT authentication (`require_admin`). Does
not mutate Windows networking, firewall rules, services, or router settings,
and does not record audit log rows for read-only diagnostics.
"""

import logging
from fastapi import APIRouter, Depends, HTTPException, status

from app.api.deps import require_admin
from app.models.user import User
from app.schemas.network import NetworkDiagnosticsResponse
from app.services.network_diagnostics_service import NetworkDiagnosticsService

logger = logging.getLogger(__name__)

# Mount under /api/v1/network cleanly alongside /auth, /dns, and /devices.
router = APIRouter(prefix="/network", tags=["Network Diagnostics"])


def get_network_diagnostics_service() -> NetworkDiagnosticsService:
    """FastAPI dependency constructing `NetworkDiagnosticsService` cleanly for test overrides."""
    # Returning a dedicated service instance lets pytest override OS collection
    # via app.dependency_overrides without patching global state.
    return NetworkDiagnosticsService()


@router.get(
    "/diagnostics",
    response_model=NetworkDiagnosticsResponse,
    summary="Inspect host network adapters, port 53 availability, and SharedAccess state",
)
async def get_network_diagnostics(
    _admin: User = Depends(require_admin),
    service: NetworkDiagnosticsService = Depends(get_network_diagnostics_service),
) -> NetworkDiagnosticsResponse:
    """
    Execute read-only host network preflight diagnostics for Windows DNS hosting.

    Inspects available interfaces, Wi-Fi/Ethernet eligibility, APIPA/IPv6
    link-local assignments, UDP and TCP port 53 listeners, and Windows
    `SharedAccess` status without altering OS configuration or writing GET audit logs.
    """
    # `_admin` enforces RBAC via `require_admin` before inspecting host interfaces,
    # ensuring unauthenticated (401) and non-admin (403) callers never view host NIC topology.
    try:
        # Delegate read-only OS inspection to the service; GET diagnostics intentionally
        # omit `audit_logs` inserts so routine UI polling does not flood database logs.
        return await service.run_diagnostics()
    except Exception as exc:
        # Log the full diagnostics traceback internally for operators while returning a
        # sanitized HTTP 500 error so internal OS/command details are never leaked to callers.
        logger.exception("Host network diagnostics failed unexpectedly.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Network diagnostics could not be completed due to an internal error.",
        ) from exc
