"""
Authentication service handling login verification, token issuance, and password changes.
"""

import uuid
from typing import Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, settings
from app.core.security import (
    TokenValidationError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.user import User
from app.repositories.audit_repo import record_audit_log
from app.repositories.user_repo import (
    get_user_by_id,
    get_user_by_username,
    update_last_login,
    update_user_password,
)
from app.schemas.auth import TokenResponse, UserProfileResponse


class AuthService:
    """Encapsulates user authentication workflows against PostgreSQL."""

    def __init__(
        self,
        session: AsyncSession,
        app_settings: Optional[Settings] = None,
    ) -> None:
        self._session = session
        self._settings = app_settings if app_settings is not None else settings

    async def login(self, username: str, password: str) -> Tuple[TokenResponse, str]:
        """
        Verify credentials and return `(TokenResponse, refresh_token)`.

        Raises HTTP 401 for unknown usernames, inactive accounts, or invalid passwords.
        """
        user = await get_user_by_username(self._session, username)
        if not user or not verify_password(password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User account is disabled.",
            )

        try:
            await update_last_login(self._session, user)
            await record_audit_log(
                session=self._session,
                action="auth.login",
                target_type="user",
                user_id=user.id,
                target_id=str(user.id),
                details={"username": user.username},
            )
            await self._session.commit()
        except Exception:
            await self._session.rollback()
            raise

        access_token = create_access_token(
            user_id=str(user.id),
            username=user.username,
            role=user.role,
            app_settings=self._settings,
        )
        refresh_token = create_refresh_token(
            user_id=str(user.id),
            app_settings=self._settings,
        )

        return (
            TokenResponse(
                access_token=access_token,
                expires_in_minutes=self._settings.ACCESS_TOKEN_EXPIRE_MINUTES,
                user=UserProfileResponse.model_validate(user),
            ),
            refresh_token,
        )

    async def refresh(self, refresh_token: str) -> TokenResponse:
        """Validate an HttpOnly refresh cookie and issue a fresh access token."""
        try:
            payload = decode_token(
                refresh_token,
                expected_type="refresh",
                app_settings=self._settings,
            )
            user_uuid = uuid.UUID(str(payload["sub"]))
        except (TokenValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh session.",
            ) from exc

        user = await get_user_by_id(self._session, user_uuid)
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account not found or disabled.",
            )

        access_token = create_access_token(
            user_id=str(user.id),
            username=user.username,
            role=user.role,
            app_settings=self._settings,
        )
        return TokenResponse(
            access_token=access_token,
            expires_in_minutes=self._settings.ACCESS_TOKEN_EXPIRE_MINUTES,
            user=UserProfileResponse.model_validate(user),
        )

    async def change_password(
        self, user: User, current_password: str, new_password: str
    ) -> None:
        """Verify the current password and store a new Argon2id password hash."""
        if not verify_password(current_password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password is incorrect.",
            )

        try:
            await update_user_password(self._session, user, hash_password(new_password))
            await record_audit_log(
                session=self._session,
                action="auth.password_change",
                target_type="user",
                user_id=user.id,
                target_id=str(user.id),
            )
            await self._session.commit()
        except Exception:
            await self._session.rollback()
            raise
