"""
Pydantic schema definitions for the system health endpoint.

Schemas define the exact JSON shape returned by FastAPI and automatically
generate OpenAPI/Swagger documentation.
"""

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """JSON response structure for `GET /api/v1/health`."""

    status: Literal["ok", "degraded"] = Field(
        ..., description="Overall backend operational state."
    )
    service: str = Field(..., description="Name of the backend service.")
    environment: str = Field(..., description="Active runtime environment.")
    database: str = Field(..., description="Live PostgreSQL connectivity result.")
    pihole_integration: str = Field(
        ..., description="Current integration stage of the Pi-hole adapter."
    )
    timestamp: datetime = Field(
        ..., description="UTC timestamp when the health check ran."
    )
