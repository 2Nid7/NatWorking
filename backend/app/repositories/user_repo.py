"""
Database repository for `User` queries and updates.

Write methods use `flush()` so the calling service/workflow owns the commit
and rollback transaction boundary.
"""

from datetime import datetime, timezone
from typing import Optional
import uuid
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User


async def get_user_by_username(
    session: AsyncSession, username: str
) -> Optional[User]:
    """Fetch a user record by unique username, or return None."""
    stmt = select(User).where(User.username == username)
    result = await session.execute(stmt)
    return result.scalar_one_or_none()


async def get_user_by_id(
    session: AsyncSession, user_id: uuid.UUID
) -> Optional[User]:
    """Fetch a user record by primary UUID, or return None."""
    stmt = select(User).where(User.id == user_id)
    result = await session.execute(stmt)
    return result.scalar_one_or_none()


async def count_users(session: AsyncSession) -> int:
    """Count total existing user accounts in PostgreSQL."""
    stmt = select(func.count()).select_from(User)
    result = await session.execute(stmt)
    return int(result.scalar_one())


async def create_user(
    session: AsyncSession,
    username: str,
    password_hash: str,
    role: str = "admin",
    email: Optional[str] = None,
) -> User:
    """Stage and flush a new user account inside the caller's transaction."""
    user = User(
        username=username,
        email=email,
        password_hash=password_hash,
        role=role,
        is_active=True,
    )
    session.add(user)
    await session.flush()
    await session.refresh(user)
    return user


async def update_last_login(session: AsyncSession, user: User) -> None:
    """Update `last_login_at` and flush within the caller's active transaction."""
    user.last_login_at = datetime.now(timezone.utc)
    await session.flush()


async def update_user_password(
    session: AsyncSession, user: User, new_password_hash: str
) -> None:
    """Update a user's Argon2id password hash and flush within the caller's transaction."""
    user.password_hash = new_password_hash
    await session.flush()
