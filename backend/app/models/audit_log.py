"""
SQLAlchemy ORM model for administrative security audit logs (`audit_logs` table).
"""

from datetime import datetime, timezone
from typing import Any, Dict, Optional
import uuid
from sqlalchemy import DateTime, ForeignKey, JSON, String, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class AuditLog(Base):
    """Records administrative actions (logins, password changes, DNS toggles)."""

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # Foreign key linking back to the acting user (nullable if system-triggered)
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # Short machine-readable event name (e.g., `auth.login`, `dns.toggle`)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    # Target resource category (e.g., `user`, `dns_engine`)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    # Optional target identifier
    target_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    # Structured metadata stored as native JSONB on PostgreSQL
    details: Mapped[Dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )
