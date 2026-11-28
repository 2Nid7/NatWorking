"""
Authentication API endpoints (`/api/v1/auth/*`).

Handles administrator login, HttpOnly refresh cookie rotation, logout,
profile inspection, and password updates.
"""

from fastapi import APIRouter, Cookie, Depends, HTTPException, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.rate_limit import enforce_login_rate_limit
from app.db.session import get_db_session
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    PasswordChangeRequest,
    TokenResponse,
    UserProfileResponse,
)
from app.services.auth_service import AuthService

REFRESH_COOKIE_NAME = "lanshield_refresh_token"

router = APIRouter(prefix="/auth", tags=["Authentication"])


def get_auth_service(session: AsyncSession = Depends(get_db_session)) -> AuthService:
    """FastAPI dependency creating `AuthService` bound to the current DB session."""
    return AuthService(session=session)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate administrator and issue tokens",
    dependencies=[Depends(enforce_login_rate_limit)],
)
async def login(
    payload: LoginRequest,
    response: Response,
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    """
    Verify username and password, return an access token in JSON, and set
    the refresh token inside an `HttpOnly; SameSite=Lax` cookie.
    """
    token_response, refresh_token = await service.login(
        username=payload.username,
        password=payload.password,
    )

    # Store refresh token in HttpOnly cookie so browser JavaScript cannot steal it
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path="/api/v1/auth",
    )
    return token_response


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Issue a fresh access token from HttpOnly refresh cookie",
)
async def refresh_session(
    lanshield_refresh_token: str | None = Cookie(default=None),
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    """Issue a new short-lived access token when a valid refresh cookie is present."""
    if not lanshield_refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh session cookie is missing.",
        )
    return await service.refresh(lanshield_refresh_token)


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Clear refresh session cookie",
)
async def logout(response: Response) -> MessageResponse:
    """Remove the HttpOnly refresh cookie on logout."""
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path="/api/v1/auth")
    return MessageResponse(message="Logged out successfully.")


@router.get(
    "/me",
    response_model=UserProfileResponse,
    summary="Get current authenticated user profile",
)
async def get_me(
    current_user: User = Depends(get_current_user),
) -> UserProfileResponse:
    """Return profile details for the currently authenticated user."""
    return UserProfileResponse.model_validate(current_user)


@router.put(
    "/password",
    response_model=MessageResponse,
    summary="Change current administrator password",
)
async def change_password(
    payload: PasswordChangeRequest,
    current_user: User = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    """Verify current password and update to a new Argon2id-hashed password."""
    await service.change_password(
        user=current_user,
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    return MessageResponse(message="Password updated successfully.")
