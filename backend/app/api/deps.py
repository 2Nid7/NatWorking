"""
Reusable FastAPI authentication and authorization dependencies.

Protected endpoints use `Depends(require_admin)` to ensure only authenticated
administrators with a valid JWT access token can view or modify DNS controls.
"""

import uuid
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import TokenValidationError, decode_token
from app.db.session import get_db_session
from app.models.user import User
from app.repositories.user_repo import get_user_by_id

# Reads `Authorization: Bearer <token>` from incoming HTTP headers
_bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    session: AsyncSession = Depends(get_db_session),
) -> User:
    """Validate the Bearer JWT access token and return the active User row."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    app_state = getattr(getattr(request, "app", None), "state", None)
    active_settings = getattr(app_state, "settings", None) or settings
    try:
        payload = decode_token(
            credentials.credentials,
            expected_type="access",
            app_settings=active_settings,
        )
        user_uuid = uuid.UUID(str(payload["sub"]))
    except (TokenValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = await get_user_by_id(session, user_uuid)
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or disabled.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


async def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Verify the authenticated user holds the `admin` role."""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges are required for this action.",
        )
    return current_user
