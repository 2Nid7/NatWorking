"""
Authentication API endpoints (`/api/v1/auth/*`).

Handles administrator login, HttpOnly refresh cookie rotation, logout,
profile inspection, and password updates.
"""

from typing import Optional
from urllib.parse import urlsplit
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.config import Settings, settings
from app.core.rate_limit import (
    enforce_login_rate_limit,
    enforce_password_change_rate_limit,
    enforce_refresh_rate_limit,
)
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


def _get_active_settings(request: Request) -> Settings:
    """Resolve app-scoped `Settings` from `request.app.state` with global fallback."""
    app_state = getattr(getattr(request, "app", None), "state", None)
    return getattr(app_state, "settings", None) or settings


def get_auth_service(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> AuthService:
    """FastAPI dependency creating `AuthService` bound to DB session and active settings."""
    return AuthService(session=session, app_settings=_get_active_settings(request))


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate administrator and issue tokens",
    dependencies=[Depends(enforce_login_rate_limit)],
)
async def login(
    request: Request,
    payload: LoginRequest,
    response: Response,
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    """
    Verify username and password, return an access token in JSON, and set
    the refresh token inside an `HttpOnly; SameSite=Lax` cookie.
    """
    active_settings = _get_active_settings(request)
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
        secure=bool(active_settings.COOKIE_SECURE),
        max_age=active_settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path="/api/v1/auth",
    )
    return token_response


def _extract_origin(raw_url: str) -> Optional[str]:
    """Normalize an Origin or Referer URL into lowercase `scheme://netloc`."""
    cleaned = raw_url.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    parsed = urlsplit(cleaned)
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def enforce_refresh_origin(request: Request) -> None:
    """
    Defense-in-depth Origin/Referer check for cookie-authenticated refresh calls.

    Allows requests matching the app's own origin or explicit `CORS_ORIGINS`.
    Rejects disallowed or `null` origins/referers with HTTP 403. When both
    Origin and Referer headers are absent (e.g., non-browser API/test clients),
    allows the call and relies on the browser `SameSite=Lax` cookie boundary.
    """
    active_settings = _get_active_settings(request)
    allowed_origins = {
        origin.rstrip("/").lower() for origin in active_settings.cors_origins_list
    }
    same_origin = f"{request.url.scheme.lower()}://{request.url.netloc.lower()}"

    raw_origin = request.headers.get("origin")
    if raw_origin is not None:
        normalized_origin = _extract_origin(raw_origin)
        if not normalized_origin or (
            normalized_origin != same_origin
            and normalized_origin not in allowed_origins
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Refresh request origin is not allowed.",
            )
        return

    raw_referer = request.headers.get("referer")
    if raw_referer is not None:
        referer_origin = _extract_origin(raw_referer)
        if not referer_origin or (
            referer_origin != same_origin and referer_origin not in allowed_origins
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Refresh request origin is not allowed.",
            )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Issue a fresh access token from HttpOnly refresh cookie",
    dependencies=[
        Depends(enforce_refresh_origin),
        Depends(enforce_refresh_rate_limit),
    ],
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
async def logout(request: Request, response: Response) -> MessageResponse:
    """Remove the HttpOnly refresh cookie on logout."""
    active_settings = _get_active_settings(request)
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path="/api/v1/auth",
        httponly=True,
        samesite="lax",
        secure=bool(active_settings.COOKIE_SECURE),
    )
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
    summary="Change current user password",
)
async def change_password(
    request: Request,
    payload: PasswordChangeRequest,
    current_user: User = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    """
    Verify current password and update to a new Argon2id-hashed password.

    Note: Rate limiting is enforced after authentication and schema validation
    so unauthenticated traffic cannot exhaust a signed-in user's budget. Keeps
    the caller's active browser session signed in; previously issued access and
    refresh tokens are not revoked server-side and remain valid until expiry.
    """
    enforce_password_change_rate_limit(request)
    await service.change_password(
        user=current_user,
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    return MessageResponse(message="Password updated successfully.")
