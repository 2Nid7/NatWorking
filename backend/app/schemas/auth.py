"""
Pydantic schemas for authentication requests, token payloads, and user profiles.
"""

from datetime import datetime
from typing import Optional
import uuid
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    """Credentials payload submitted to `POST /api/v1/auth/login`."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserProfileResponse(BaseModel):
    """Public-safe representation of an authenticated user (never includes password hash)."""

    id: uuid.UUID
    username: str
    email: Optional[str] = None
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    """Access token and user profile returned on login or token refresh."""

    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserProfileResponse


class PasswordChangeRequest(BaseModel):
    """Payload for `PUT /api/v1/auth/password`."""

    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=256)


class MessageResponse(BaseModel):
    """Simple confirmation message response."""

    message: str
