"""
Health-check endpoint for verifying backend and PostgreSQL availability.
"""

from datetime import datetime, timezone
from fastapi import APIRouter

from app.core.config import settings
from app.db.session import check_database_connection
from app.integrations.pihole.client import pihole_adapter
from app.schemas.health import HealthResponse

# Create an isolated router for health endpoints
router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Check system health")
async def get_health() -> HealthResponse:
    """
    Verify that the FastAPI backend is running and test live PostgreSQL and Pi-hole connectivity.

    Returns `status="ok"` when both PostgreSQL and Pi-hole respond, or
    `status="degraded"` when either downstream service is currently unreachable.
    """
    # Query PostgreSQL with `SELECT 1` to check real database connectivity
    db_connected, db_status = await check_database_connection()
    # Query Pi-hole's REST API to confirm the DNS control plane is reachable
    pihole_connected = await pihole_adapter.is_reachable()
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
