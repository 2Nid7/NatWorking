"""
Initial administrator account seeding helper.

Creates the first `admin` account automatically from `.env` credentials
(`INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD`) if `users` is empty.
"""

import logging
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import hash_password
from app.repositories.user_repo import count_users, create_user

logger = logging.getLogger(__name__)


async def ensure_initial_admin(session: AsyncSession) -> bool:
    """
    Create the initial admin account if no users exist yet.

    Returns:
        bool: True if a new admin user was created, False if users already exist
        or initial password is not configured.
    """
    existing_count = await count_users(session)
    if existing_count > 0:
        return False

    if not settings.INITIAL_ADMIN_PASSWORD:
        logger.warning(
            "INITIAL_ADMIN_PASSWORD is empty; skipping automatic admin user seed."
        )
        return False

    await create_user(
        session=session,
        username=settings.INITIAL_ADMIN_USERNAME,
        password_hash=hash_password(settings.INITIAL_ADMIN_PASSWORD),
        role="admin",
    )
    await session.commit()
    logger.info("Seeded initial admin user '%s'.", settings.INITIAL_ADMIN_USERNAME)
    return True
