"""
Security utilities for password hashing (Argon2id) and JWT token management.

Uses `pwdlib` with `Argon2Hasher` (memory-hard password hashing resistant to
GPU brute-force attacks) and `PyJWT` for signed short-lived access tokens and
longer-lived refresh tokens.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Literal
import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import settings

# Configure Argon2id as the sole password hashing algorithm
_password_hash = PasswordHash((Argon2Hasher(),))


class TokenValidationError(Exception):
    """Raised when a JWT token is missing, malformed, expired, or wrong type."""


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id with a random salt."""
    return _password_hash.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    return _password_hash.verify(plain_password, password_hash)


def create_access_token(user_id: str, username: str, role: str) -> str:
    """Create a signed, short-lived JWT access token for API authorization."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload: Dict[str, Any] = {
        "sub": user_id,
        "username": username,
        "role": role,
        "type": "access",
        "iat": now,
        "exp": expires_at,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def create_refresh_token(user_id: str) -> str:
    """Create a signed refresh token stored inside an HttpOnly cookie."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    payload: Dict[str, Any] = {
        "sub": user_id,
        "type": "refresh",
        "iat": now,
        "exp": expires_at,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_token(
    token: str, expected_type: Literal["access", "refresh"]
) -> Dict[str, Any]:
    """
    Verify a JWT signature, expiration, and token type (`access` vs `refresh`).

    Raises:
        TokenValidationError: If validation fails for any reason.
    """
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except jwt.PyJWTError as exc:
        raise TokenValidationError("Invalid or expired authentication token.") from exc

    if payload.get("type") != expected_type:
        raise TokenValidationError("Token type mismatch.")
    if not payload.get("sub"):
        raise TokenValidationError("Token missing subject claim.")

    return payload
