"""
Health-check endpoint for verifying backend and PostgreSQL availability.
"""

from datetime import datetime, timezone
from fastapi import APIRouter

from app.core.config import settings
from app.db.session import check_database_connection
from app.schemas.health import HealthResponse

# Create an isolated router for health endpoints
router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Check system health")
async def get_health() -> HealthResponse:
    """
    Verify that the FastAPI backend is running and test live PostgreSQL connectivity.

    Returns `status="ok"` when PostgreSQL responds, or `status="degraded"` when
    the API is alive but PostgreSQL is currently unreachable.
    """
    # Query PostgreSQL with `SELECT 1` to check real database connectivity
    db_connected, db_status = await check_database_connection()

    # Report "ok" only when the database is also reachable
    overall_status = "ok" if db_connected else "degraded"

    return HealthResponse(
        status=overall_status,
        service=settings.APP_NAME,
        environment=settings.APP_ENV,
        database=db_status,
        pihole_integration="prepared_not_enabled",
        timestamp=datetime.now(timezone.utc),
    )
