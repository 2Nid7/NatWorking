"""
Pydantic schemas for authentication requests, token payloads, and user profiles.
"""

from datetime import datetime
from typing import Optional
import uuid
from pydantic import BaseModel, Field, field_validator, model_validator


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

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        """
        Require at least 8 non-whitespace characters without trimming or altering
        the caller's exact password string before Argon2id hashing.
        """
        non_whitespace_count = sum(1 for ch in value if not ch.isspace())
        if non_whitespace_count == 0:
            raise ValueError("New password must not be blank or whitespace-only.")
        if non_whitespace_count < 8:
            raise ValueError(
                "New password must contain at least 8 non-whitespace characters."
            )
        return value

    @model_validator(mode="after")
    def validate_password_differs(self) -> "PasswordChangeRequest":
        """Reject no-op updates where the new password equals the current password."""
        if self.new_password == self.current_password:
            raise ValueError(
                "New password must be different from your current password."
            )
        return self


class MessageResponse(BaseModel):
    """Simple confirmation message response."""

    message: str
