"""
Health-check endpoint for verifying backend and PostgreSQL availability.
"""

import logging
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Request

from app.api.v1.dns import get_dns_provider
from app.core.config import settings
from app.db.session import check_database_connection
from app.integrations.pihole.base import DNSProvider
# Retained as a compatibility alias so existing tests patching
# `app.api.v1.health.pihole_adapter.is_reachable` still mutate the fallback singleton.
from app.integrations.pihole.client import pihole_adapter
from app.integrations.pihole.exceptions import PiholeError
from app.schemas.health import HealthResponse

logger = logging.getLogger(__name__)

# Create an isolated router for health endpoints
router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Check system health")
async def get_health(
    request: Request,
    provider: DNSProvider = Depends(get_dns_provider),
) -> HealthResponse:
    """
    Verify that the FastAPI backend is running and test live PostgreSQL and Pi-hole connectivity.

    Resolves the application-scoped database engine from `request.app.state`
    (falling back to the module-level engine when absent) and obtains the
    Pi-hole adapter via `Depends(get_dns_provider)`. Returns `status="ok"` when
    both PostgreSQL and Pi-hole respond, or `status="degraded"` when either
    downstream service is currently unreachable.
    """
    # Resolve the app-scoped engine when lifespan has initialized it; None triggers global fallback
    app_state = getattr(getattr(request, "app", None), "state", None)
    scoped_engine = getattr(app_state, "db_engine", None)
    # Query PostgreSQL with `SELECT 1` to check real database connectivity
    db_connected, db_status = await check_database_connection(scoped_engine)
    # Query the injected DNS provider without letting expected Pi-hole errors fail health checks
    try:
        pihole_connected = await provider.is_reachable()
    except PiholeError as exc:
        logger.warning(
            "Pi-hole reachability check failed (%s); reporting integration unreachable.",
            type(exc).__name__,
        )
        pihole_connected = False
    pihole_status = "connected" if pihole_connected else "unreachable"

    # Report "ok" only when both PostgreSQL and Pi-hole are reachable
    overall_status = "ok" if (db_connected and pihole_connected) else "degraded"

    return HealthResponse(
        status=overall_status,
        service=settings.APP_NAME,
        environment=settings.APP_ENV,
        database=db_status,
        pihole_integration=pihole_status,
        timestamp=datetime.now(timezone.utc),
    )
