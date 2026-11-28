"""
Automated tests for password hashing, JWT tokens, rate limiting, and `/api/v1/auth/*`.
"""

from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch
import uuid
from fastapi import HTTPException
import httpx
import pytest

from app.core.rate_limit import LoginRateLimiter
from app.core.security import (
    TokenValidationError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.db.session import get_db_session
from app.main import app
from app.models.user import User


def test_argon2id_password_hashing_and_verification() -> None:
    """Verify passwords hash with Argon2id and verify properly."""
    hashed = hash_password("StrongPass123!")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongPass123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_jwt_access_and_refresh_type_separation() -> None:
    """Ensure refresh tokens cannot be accepted as access tokens and vice versa."""
    uid = str(uuid.uuid4())
    access = create_access_token(user_id=uid, username="admin", role="admin")
    refresh = create_refresh_token(user_id=uid)

    access_payload = decode_token(access, expected_type="access")
    assert access_payload["sub"] == uid
    assert access_payload["role"] == "admin"

    with pytest.raises(TokenValidationError):
        decode_token(refresh, expected_type="access")

    with pytest.raises(TokenValidationError):
        decode_token(access, expected_type="refresh")


def test_login_rate_limiter_blocks_excess_attempts() -> None:
    """Rate limiter raises HTTP 429 once max_attempts is exceeded."""
    limiter = LoginRateLimiter(max_attempts=2, window_seconds=60)
    limiter.check_and_record("192.168.1.10")
    limiter.check_and_record("192.168.1.10")

    with pytest.raises(HTTPException) as exc_info:
        limiter.check_and_record("192.168.1.10")
    assert exc_info.value.status_code == 429


async def test_auth_login_me_refresh_and_logout_flow() -> None:
    """Verify login sets HttpOnly refresh cookie and returns valid Bearer JWT for /me."""
    fake_user = User(
        id=uuid.uuid4(),
        username="admin",
        email="admin@lanshield.local",
        password_hash=hash_password("AdminSecret123!"),
        role="admin",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )

    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    app.dependency_overrides[get_db_session] = override_db

    try:
        with (
            patch(
                "app.services.auth_service.get_user_by_username",
                new=AsyncMock(return_value=fake_user),
            ),
            patch(
                "app.services.auth_service.get_user_by_id",
                new=AsyncMock(return_value=fake_user),
            ),
            patch(
                "app.api.deps.get_user_by_id",
                new=AsyncMock(return_value=fake_user),
            ),
            patch(
                "app.services.auth_service.update_last_login",
                new=AsyncMock(),
            ),
            patch(
                "app.services.auth_service.record_audit_log",
                new=AsyncMock(),
            ),
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                bad_res = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "wrong"},
                )
                assert bad_res.status_code == 401

                login_res = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "AdminSecret123!"},
                )
                assert login_res.status_code == 200
                body = login_res.json()
                assert body["token_type"] == "bearer"
                assert body["user"]["username"] == "admin"
                assert "lanshield_refresh_token" in login_res.cookies

                me_res = await client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {body['access_token']}"},
                )
                assert me_res.status_code == 200
                assert me_res.json()["username"] == "admin"

                refresh_res = await client.post("/api/v1/auth/refresh")
                assert refresh_res.status_code == 200
                assert "access_token" in refresh_res.json()

                logout_res = await client.post("/api/v1/auth/logout")
                assert logout_res.status_code == 200
    finally:
        app.dependency_overrides.clear()
