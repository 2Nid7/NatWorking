"""
Pydantic data-transfer schemas (DTOs) for the Device Management service layer.

Defines validated input models for device registration, updates, IP association,
and serialized output models safe for async PostgreSQL responses.
"""

from datetime import datetime
from typing import Any, List, Optional
import uuid
from pydantic import BaseModel, Field, field_validator

from app.core.network_validators import (
    normalize_and_validate_device_name,
    normalize_and_validate_hostname,
    normalize_and_validate_ip,
    normalize_and_validate_mac,
)
from app.models.enums import (
    DeviceStatus,
    DeviceType,
    FilteringMode,
    RegistrationSource,
)


class DeviceIPCreateInput(BaseModel):
    """Input payload for associating an IPv4 or IPv6 address with a device."""

    ip_address: str = Field(..., min_length=2, max_length=45)
    is_primary: bool = Field(default=False)
    source: RegistrationSource = Field(default=RegistrationSource.MANUAL)
    expires_at: Optional[datetime] = Field(default=None)

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        """Validate and normalize IPv4/IPv6 strings."""
        normalized, _ = normalize_and_validate_ip(value)
        return normalized


class DeviceIPResponse(BaseModel):
    """Serialized view of a single current or historical device IP association."""

    id: uuid.UUID
    device_id: uuid.UUID
    ip_address: str
    ip_version: int
    is_primary: bool
    is_active: bool
    source: RegistrationSource
    first_seen_at: datetime
    last_seen_at: datetime
    expires_at: Optional[datetime] = None

    model_config = {"from_attributes": True}

    @field_validator("ip_address", mode="before")
    @classmethod
    def coerce_inet_to_str(cls, value: Any) -> str:
        """Convert PostgreSQL `INET` (`ipaddress.IPv4Address`/`IPv6Address`) to `str`."""
        return str(value)


class DeviceCreateInput(BaseModel):
    """Input payload for registering a new LAN device."""

    name: str = Field(..., min_length=1, max_length=120)
    hostname: Optional[str] = Field(default=None, max_length=255)
    mac_address: Optional[str] = Field(default=None, max_length=24)
    device_type: DeviceType = Field(default=DeviceType.UNKNOWN)
    operating_system: Optional[str] = Field(default=None, max_length=80)
    vendor: Optional[str] = Field(default=None, max_length=120)
    registration_source: RegistrationSource = Field(default=RegistrationSource.MANUAL)
    status: DeviceStatus = Field(default=DeviceStatus.ACTIVE)
    # Configuration metadata only; not enforced on Pi-hole in Step 9.3
    filtering_mode: FilteringMode = Field(default=FilteringMode.DEFAULT)
    notes: Optional[str] = Field(default=None, max_length=2000)
    ips: List[DeviceIPCreateInput] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return normalize_and_validate_device_name(value)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: Optional[str]) -> Optional[str]:
        return normalize_and_validate_hostname(value)

    @field_validator("mac_address")
    @classmethod
    def validate_mac(cls, value: Optional[str]) -> Optional[str]:
        return normalize_and_validate_mac(value)


class DeviceUpdateInput(BaseModel):
    """Partial update payload for modifying an existing device."""

    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    hostname: Optional[str] = Field(default=None, max_length=255)
    mac_address: Optional[str] = Field(default=None, max_length=24)
    device_type: Optional[DeviceType] = None
    operating_system: Optional[str] = Field(default=None, max_length=80)
    vendor: Optional[str] = Field(default=None, max_length=120)
    status: Optional[DeviceStatus] = None
    filtering_mode: Optional[FilteringMode] = None
    notes: Optional[str] = Field(default=None, max_length=2000)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return normalize_and_validate_device_name(value)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: Optional[str]) -> Optional[str]:
        return normalize_and_validate_hostname(value)

    @field_validator("mac_address")
    @classmethod
    def validate_mac(cls, value: Optional[str]) -> Optional[str]:
        return normalize_and_validate_mac(value)


class DeviceResponse(BaseModel):
    """Serialized device record including associated IPv4/IPv6 addresses."""

    id: uuid.UUID
    name: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    is_randomized_mac: bool
    device_type: DeviceType
    operating_system: Optional[str] = None
    vendor: Optional[str] = None
    registration_source: RegistrationSource
    status: DeviceStatus
    filtering_mode: FilteringMode
    pihole_client_id: Optional[int] = None
    notes: Optional[str] = None
    first_seen_at: datetime
    last_seen_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    ips: List[DeviceIPResponse] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class DeviceListResponse(BaseModel):
    """Paginated device list returned by listing and search operations."""

    devices: List[DeviceResponse]
    total: int
    limit: int
    offset: int


class DeviceIPListResponse(BaseModel):
    """List of active and/or historical IP associations for a single device."""

    device_id: uuid.UUID
    ips: List[DeviceIPResponse]
    total: int
