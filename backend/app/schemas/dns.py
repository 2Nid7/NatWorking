"""
Pydantic request and response schemas for the DNS Filtering Management endpoints.
"""

from typing import Literal, Optional
from pydantic import BaseModel, Field


class DNSStatusResponse(BaseModel):
    """Combined DNS blocking state and live summary statistics from Pi-hole."""

    enabled: bool = Field(..., description="True when DNS filtering is active.")
    status: Literal["enabled", "disabled"] = Field(
        ..., description="Human-readable blocking state."
    )
    timer_seconds: Optional[int] = Field(
        default=None,
        description="Remaining seconds before automatic resume if temporarily paused.",
    )
    total_queries: int = Field(..., description="Total DNS queries handled.")
    blocked_queries: int = Field(..., description="Total DNS queries blocked.")
    percent_blocked: float = Field(..., description="Percentage of queries blocked.")
    domains_being_blocked: int = Field(
        ..., description="Total domains compiled in Pi-hole Gravity."
    )
    active_clients: int = Field(..., description="Active LAN clients observed.")


class DNSToggleRequest(BaseModel):
    """Payload to enable, disable, or temporarily pause DNS filtering."""

    enabled: bool = Field(..., description="Target filtering state (`true` or `false`).")
    duration_seconds: Optional[int] = Field(
        default=None,
        ge=10,
        le=86400,
        description="Optional auto-restore timer in seconds (10s to 24h) when pausing.",
    )


class GravityRefreshResponse(BaseModel):
    """Response returned after triggering a Pi-hole Gravity blocklist update."""

    status: Literal["ok"] = Field(..., description="Completion indicator.")
    message: str = Field(..., description="Summary message from Pi-hole Gravity.")
