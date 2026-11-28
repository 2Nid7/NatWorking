"""
SQLAlchemy ORM model for tracked LAN devices (`devices` table).
"""

from datetime import datetime, timezone
from typing import TYPE_CHECKING, List, Optional
import uuid
from sqlalchemy import Boolean, CheckConstraint, DateTime, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.core.network_validators import (
    is_locally_administered_mac,
    normalize_and_validate_mac,
)
from app.db.session import Base
from app.models.enums import (
    DeviceStatus,
    DeviceType,
    FilteringMode,
    RegistrationSource,
)

if TYPE_CHECKING:
    from app.models.device_ip import DeviceIP

# Precompute valid string sets for fast runtime validation
_VALID_DEVICE_TYPES = {e.value for e in DeviceType}
_VALID_SOURCES = {e.value for e in RegistrationSource}
_VALID_STATUSES = {e.value for e in DeviceStatus}
_VALID_MODES = {e.value for e in FilteringMode}


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Device(Base):
    """
    Represents a logical network device (Smart TV, phone, PC, IoT appliance).

    Uses an immutable UUID primary key rather than an IP address so DHCP lease
    changes or IPv6 address rotation never break device identity or history.
    """

    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(
            "device_type IN ('browser_pc','mobile','smart_tv','iot','router','gaming_console','other','unknown')",
            name="ck_devices_device_type",
        ),
        CheckConstraint(
            "registration_source IN ('manual','pihole_network','dhcp_lease','router_api','linux_arp')",
            name="ck_devices_registration_source",
        ),
        CheckConstraint(
            "status IN ('active','inactive','offline','archived')",
            name="ck_devices_status",
        ),
        CheckConstraint(
            "filtering_mode IN ('default','strict','bypass','custom')",
            name="ck_devices_filtering_mode",
        ),
    )

    # Permanent UUID primary key; never derived from temporary IP or MAC values
    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # Human-friendly device label shown on dashboards (e.g., "Living Room LG TV")
    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    # Network hostname discovered via DNS/mDNS/DHCP when available
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # Optional Layer-2 MAC address (`aa:bb:cc:dd:ee:ff`); nullable when unseen
    mac_address: Mapped[Optional[str]] = mapped_column(
        String(17), unique=True, index=True, nullable=True
    )
    # Flags software-randomized MACs (iOS/Android/Windows Private Wi-Fi Address)
    is_randomized_mac: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    # Categorization for reporting and future group policy recommendations
    device_type: Mapped[str] = mapped_column(
        String(40), nullable=False, default=DeviceType.UNKNOWN.value, index=True
    )
    # Optional operating system name (e.g., Android, iOS, webOS, Windows, Linux)
    operating_system: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    # Optional hardware manufacturer derived from MAC OUI or manual entry
    vendor: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    # Tracks whether the device was manually registered or discovered later
    registration_source: Mapped[str] = mapped_column(
        String(40), nullable=False, default=RegistrationSource.MANUAL.value
    )
    # Current operational state (`active`, `inactive`, `offline`, `archived`)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=DeviceStatus.ACTIVE.value, index=True
    )
    # Configuration metadata for intended filtering profile (enforced in later stage)
    filtering_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, default=FilteringMode.DEFAULT.value
    )
    # Optional Pi-hole /api/clients identifier for future policy synchronization
    pihole_client_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    # Free-form administrator notes (e.g., room location or OTT compatibility quirks)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # When this device was first seen or registered
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    # Most recent DNS or network activity timestamp (nullable until first seen)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Record creation and modification audit timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )

    # One-to-many IPv4/IPv6 history; `selectin` prevents async lazy-load errors
    ips: Mapped[List["DeviceIP"]] = relationship(
        "DeviceIP",
        back_populates="device",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )

    @validates("mac_address")
    def _validate_mac_address(
        self, _key: str, value: Optional[str]
    ) -> Optional[str]:
        """Normalize MAC addresses and flag locally-administered/randomized MACs."""
        normalized = normalize_and_validate_mac(value)
        if normalized is not None and is_locally_administered_mac(normalized):
            self.is_randomized_mac = True
        elif normalized is None:
            self.is_randomized_mac = False
        return normalized

    @validates("device_type")
    def _validate_device_type(self, _key: str, value: str) -> str:
        """Ensure device_type matches an allowed `DeviceType` enum value."""
        raw = value.value if isinstance(value, DeviceType) else str(value)
        if raw not in _VALID_DEVICE_TYPES:
            raise ValueError(f"Unsupported device_type: {value!r}")
        return raw

    @validates("registration_source")
    def _validate_registration_source(self, _key: str, value: str) -> str:
        """Ensure registration_source matches an allowed `RegistrationSource` value."""
        raw = value.value if isinstance(value, RegistrationSource) else str(value)
        if raw not in _VALID_SOURCES:
            raise ValueError(f"Unsupported registration_source: {value!r}")
        return raw

    @validates("status")
    def _validate_status(self, _key: str, value: str) -> str:
        """Ensure status matches an allowed `DeviceStatus` enum value."""
        raw = value.value if isinstance(value, DeviceStatus) else str(value)
        if raw not in _VALID_STATUSES:
            raise ValueError(f"Unsupported status: {value!r}")
        return raw

    @validates("filtering_mode")
    def _validate_filtering_mode(self, _key: str, value: str) -> str:
        """Ensure filtering_mode matches an allowed `FilteringMode` enum value."""
        raw = value.value if isinstance(value, FilteringMode) else str(value)
        if raw not in _VALID_MODES:
            raise ValueError(f"Unsupported filtering_mode: {value!r}")
        return raw
