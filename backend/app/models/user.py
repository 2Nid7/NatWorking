"""
SQLAlchemy ORM model for LANShield administrator accounts (`users` table).
"""

from datetime import datetime, timezone
from typing import Optional
import uuid
from sqlalchemy import Boolean, DateTime, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class User(Base):
    """Represents an authenticated LANShield administrator or viewer account."""

    __tablename__ = "users"

    # Primary UUID identifier generated automatically in Python
    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # Unique login username (indexed for fast login lookups)
    username: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    # Optional contact email for administrative accounts
    email: Mapped[Optional[str]] = mapped_column(
        String(255), unique=True, nullable=True
    )
    # Argon2id password hash (never store plaintext passwords)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    # Role for RBAC authorization (`admin` or `viewer`)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="admin")
    # Allows disabling compromised or retired accounts without deleting audit history
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # UTC timestamp of account creation
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    # UTC timestamp of the user's most recent successful login
    last_login_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
