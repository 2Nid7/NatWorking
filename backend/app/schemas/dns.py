"""
Pydantic request and response schemas for the DNS Filtering Management endpoints.
"""

from datetime import datetime
import re
from typing import List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

from app.schemas.device_activity import AttributedDNSQuery

# Strict hostname/domain validation pattern (rejects whitespace, slashes, and control chars)
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def validate_domain_value(raw_domain: str) -> str:
    """Normalize and validate an exact DNS domain name."""
    cleaned = raw_domain.strip().lower().rstrip(".")
    if not _DOMAIN_PATTERN.match(cleaned):
        raise ValueError("Invalid domain name format.")
    return cleaned


class DNSHealthResponse(BaseModel):
    """Health status of the underlying Pi-hole DNS engine integration."""

    status: Literal["connected", "unreachable"]
    engine: Literal["pihole_v6"] = "pihole_v6"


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


class DNSStatsResponse(BaseModel):
    """Detailed real-time DNS statistics retrieved from Pi-hole."""

    total_queries: int
    blocked_queries: int
    allowed_queries: int
    forwarded_queries: int
    cached_queries: int
    percent_blocked: float
    unique_domains: int
    domains_being_blocked: int
    active_clients: int
    blocking_enabled: bool


class DNSTopDomainItem(BaseModel):
    """Single top permitted or blocked domain entry returned by Pi-hole."""

    domain: str
    count: int = Field(..., ge=0)


class DNSTopDomainsResponse(BaseModel):
    """Combined top permitted and blocked domain rankings."""

    permitted: List[DNSTopDomainItem]
    blocked: List[DNSTopDomainItem]
    limit: int = Field(..., ge=1, le=100)


class DNSTopClientItem(BaseModel):
    """Single top querying client entry returned by Pi-hole."""

    ip: str
    name: Optional[str] = None
    count: int = Field(..., ge=0)


class DNSTopClientsResponse(BaseModel):
    """Combined top clients ranked by total and blocked DNS queries."""

    total_clients: List[DNSTopClientItem]
    blocked_clients: List[DNSTopClientItem]
    limit: int = Field(..., ge=1, le=100)


class DNSToggleRequest(BaseModel):
    """Payload to enable, disable, or temporarily pause DNS filtering."""

    enabled: bool = Field(..., description="Target filtering state (`true` or `false`).")
    duration_seconds: Optional[int] = Field(
        default=None,
        ge=10,
        le=86400,
        description="Optional auto-restore timer in seconds (10s to 24h) when pausing.",
    )


class DNSDisableRequest(BaseModel):
    """Optional payload for `POST /api/v1/dns/disable` supporting timed pause."""

    duration_seconds: Optional[int] = Field(
        default=None,
        ge=10,
        le=86400,
        description="Optional duration in seconds before Pi-hole auto-enables blocking.",
    )


class DNSQueryEntryResponse(BaseModel):
    """Single recent DNS query entry returned from Pi-hole."""

    query_id: Optional[int] = None
    timestamp: Optional[datetime] = None
    domain: str
    query_type: str
    status: str
    client_ip: Optional[str] = None
    client_name: Optional[str] = None
    reply_type: Optional[str] = None


class DNSQueryListResponse(BaseModel):
    """Paginated response wrapper for `GET /api/v1/dns/queries`."""

    queries: List[DNSQueryEntryResponse]
    total_records: int
    filtered_records: int
    limit: int
    offset: int
    cursor: Optional[int] = None
    earliest_timestamp: Optional[datetime] = None


class DNSAttributedQueryListResponse(BaseModel):
    """
    Paginated DNS query response enriched with device attribution (`include_attribution=true`).
    """

    queries: List[AttributedDNSQuery]
    total_records: int
    filtered_records: int
    limit: int
    offset: int
    cursor: Optional[int] = None
    earliest_timestamp: Optional[datetime] = None


class DomainRuleRequest(BaseModel):
    """Payload to add an exact allow or block rule for a domain."""

    domain: str = Field(..., min_length=3, max_length=253)
    comment: Optional[str] = Field(default=None, max_length=200)

    @field_validator("domain")
    @classmethod
    def check_domain(cls, value: str) -> str:
        """Ensure submitted domain is well-formed and lowercase."""
        return validate_domain_value(value)


class DomainRuleResponse(BaseModel):
    """Representation of an exact allow or deny rule in Pi-hole."""

    domain: str
    rule_type: Literal["allow", "deny"]
    kind: Literal["exact", "regex"]
    comment: Optional[str] = None
    enabled: bool


class DomainRuleListResponse(BaseModel):
    """List wrapper for exact allow or deny rules."""

    rules: List[DomainRuleResponse]


class GravityRefreshResponse(BaseModel):
    """Response returned after triggering a Pi-hole Gravity blocklist update."""

    status: Literal["ok"] = Field(..., description="Completion indicator.")
    message: str = Field(..., description="Summary message from Pi-hole Gravity.")
