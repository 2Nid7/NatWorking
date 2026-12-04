"""
Initial administrator account seeding helper.

Creates the first `admin` account automatically from `.env` credentials
(`INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD`) if `users` is empty.
"""

import logging
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, settings
from app.core.security import hash_password
from app.repositories.user_repo import count_users, create_user

logger = logging.getLogger(__name__)


async def ensure_initial_admin(
    session: AsyncSession,
    app_settings: Optional[Settings] = None,
) -> bool:
    """
    Create the initial admin account if no users exist yet.

    Args:
        session: Active async database session used to check and insert the user.
        app_settings: Optional `Settings` instance supplying initial admin
            credentials (`INITIAL_ADMIN_USERNAME`, optional `INITIAL_ADMIN_EMAIL`,
            and `INITIAL_ADMIN_PASSWORD`). Defaults to module-level `settings` so
            existing callers remain compatible.

    Returns:
        bool: True if a new admin user was created, False if users already exist
        or initial password is not configured.
    """
    # Prefer caller-supplied settings; fall back to module-level settings when omitted
    active_settings = app_settings if app_settings is not None else settings

    existing_count = await count_users(session)
    if existing_count > 0:
        return False

    if not active_settings.INITIAL_ADMIN_PASSWORD:
        logger.warning(
            "INITIAL_ADMIN_PASSWORD is empty; skipping automatic admin user seed."
        )
        return False

    # Read INITIAL_ADMIN_EMAIL safely because current Settings only defines username/password
    raw_email = getattr(active_settings, "INITIAL_ADMIN_EMAIL", None)
    admin_email = raw_email.strip() or None if isinstance(raw_email, str) else None

    await create_user(
        session=session,
        username=active_settings.INITIAL_ADMIN_USERNAME,
        password_hash=hash_password(active_settings.INITIAL_ADMIN_PASSWORD),
        role="admin",
        email=admin_email,
    )
    await session.commit()
    # Log only the username; never log INITIAL_ADMIN_PASSWORD
    logger.info("Seeded initial admin user '%s'.", active_settings.INITIAL_ADMIN_USERNAME)
    return True
