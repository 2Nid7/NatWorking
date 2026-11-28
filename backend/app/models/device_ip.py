"""
SQLAlchemy ORM model for device IPv4/IPv6 associations (`device_ips` table).
"""

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Optional
import uuid
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    SmallInteger,
    String,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.core.network_validators import normalize_and_validate_ip
from app.db.session import Base
from app.models.enums import RegistrationSource

if TYPE_CHECKING:
    from app.models.device import Device

_VALID_SOURCES = {e.value for e in RegistrationSource}


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class DeviceIP(Base):
    """
    Tracks current and historical IPv4/IPv6 addresses belonging to a `Device`.

    Separating IPs into a child table allows one device to hold both IPv4 and
    multiple IPv6 addresses simultaneously, preserves DHCP lease history when
    `is_active` is set to False, and uses a partial unique index to prevent two
    devices from sharing the same currently active IP address.
    """

    __tablename__ = "device_ips"
    __table_args__ = (
        CheckConstraint("ip_version IN (4, 6)", name="ck_device_ips_ip_version"),
        CheckConstraint(
            "source IN ('manual','pihole_network','dhcp_lease','router_api','linux_arp')",
            name="ck_device_ips_source",
        ),
        # Partial unique index: guarantees an IP can only be ACTIVE on one device at a time
        # while allowing historical (`is_active = false`) IP rows to remain preserved.
        Index(
            "uq_device_ips_active_ip",
            "ip_address",
            unique=True,
            postgresql_where=text("is_active = true"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # Cascade delete removes IP associations automatically when parent Device is deleted
    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Native PostgreSQL INET type supporting both IPv4 and IPv6 addresses
    ip_address: Mapped[str] = mapped_column(
        String(45).with_variant(INET(), "postgresql"),
        nullable=False,
        index=True,
    )
    # 4 for IPv4, 6 for IPv6 (populated automatically during validation)
    ip_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    # Marks the primary display IP address for the device
    is_primary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # True while currently leased/assigned to this device; False for historical entries
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, index=True
    )
    # Origin of this IP observation (`manual`, `pihole_network`, `dhcp_lease`, etc.)
    source: Mapped[str] = mapped_column(
        String(40), nullable=False, default=RegistrationSource.MANUAL.value
    )
    # When this IP was first observed on this device
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    # Most recent time this IP was seen active on this device
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    # Optional DHCP lease expiration or IPv6 privacy lifetime timestamp
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    device: Mapped["Device"] = relationship("Device", back_populates="ips")

    @validates("ip_address")
    def _validate_ip_address(self, _key: str, value: Any) -> str:
        """Validate IPv4/IPv6 syntax and automatically synchronize `ip_version`."""
        normalized_ip, version = normalize_and_validate_ip(str(value))
        self.ip_version = version
        return normalized_ip

    @validates("source")
    def _validate_source(self, _key: str, value: str) -> str:
        """Ensure source matches an allowed `RegistrationSource` enum value."""
        raw = value.value if isinstance(value, RegistrationSource) else str(value)
        if raw not in _VALID_SOURCES:
            raise ValueError(f"Unsupported IP source: {value!r}")
        return raw
