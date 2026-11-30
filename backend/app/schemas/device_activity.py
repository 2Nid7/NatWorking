"""
Pydantic response schemas for `DeviceActivityService` (Step 9.5.3).

Defines typed attribution models, paginated per-device DNS query responses,
and bounded per-device DNS statistics models without altering Pi-hole's
underlying `DNSQueryRecord` dataclass.
"""

from datetime import datetime
from typing import List, Optional
import uuid
from pydantic import BaseModel, Field

from app.models.enums import AttributionStatus, DeviceStatus, DeviceType


class AttributedDeviceSummary(BaseModel):
    """Compact device metadata attached to an attributed DNS query."""

    id: uuid.UUID
    name: str
    hostname: Optional[str] = None
    device_type: DeviceType
    status: DeviceStatus

    model_config = {"from_attributes": True}


class AttributedDNSQuery(BaseModel):
    """
    Pi-hole DNS query enriched with historical device attribution metadata.

    Preserves all original Pi-hole query fields (`query_id`, `timestamp`,
    `domain`, `query_type`, `status`, `client_ip`, `client_name`, `reply_type`)
    even when attribution fails or matches shared infrastructure.
    """

    query_id: Optional[int] = None
    timestamp: Optional[datetime] = None
    domain: str
    query_type: str
    status: str
    client_ip: Optional[str] = None
    client_name: Optional[str] = None
    reply_type: Optional[str] = None
    attribution_status: AttributionStatus
    attribution_reason: str
    matched_ip: Optional[str] = None
    device: Optional[AttributedDeviceSummary] = None
    candidate_device_ids: List[uuid.UUID] = Field(default_factory=list)


# Public REST alias matching naming conventions in API route handlers and docs.
DeviceDNSQueryResponse = AttributedDNSQuery


class DeviceDNSQueryListResponse(BaseModel):
    """
    Bounded, globally merged paginated DNS queries for a single registered device.
    """

    device_id: uuid.UUID
    device_name: str
    queries: List[AttributedDNSQuery]
    total_records: int
    limit: int
    offset: int
    scanned_ip_windows: int
    total_ip_windows: int
    is_truncated: bool = False
    truncation_reason: Optional[str] = None


class DeviceDNSStatsResponse(BaseModel):
    """
    Bounded retention-window DNS statistics computed for a single device.

    Counts reflect only the scanned `[window_start, window_end]` window available
    in Pi-hole's query engine (never lifetime totals).
    """

    device_id: uuid.UUID
    device_name: str
    window_hours: Optional[int] = None
    window_start: datetime
    window_end: datetime
    total_queries: int
    blocked_queries: int
    allowed_queries: int
    other_queries: int
    unique_queried_domains: int
    last_activity_time: Optional[datetime] = None
    block_percentage: float
    scanned_ip_windows: int
    total_ip_windows: int
    max_queries_scanned_limit: int
    is_truncated: bool = False
    truncation_reason: Optional[str] = None
