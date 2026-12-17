"""
Automated tests for password hashing, JWT tokens, rate limiting, and `/api/v1/auth/*`.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch
import uuid
from fastapi import HTTPException
import httpx
import jwt
import pytest

from app.core.config import settings
from app.core.rate_limit import (
    LoginRateLimiter,
    login_rate_limiter,
    password_change_rate_limiter,
    refresh_rate_limiter,
)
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
        refresh_rate_limiter.reset()
        login_rate_limiter.reset()
        app.dependency_overrides.clear()


async def test_refresh_endpoint_token_validation_origin_protection_and_rate_limit() -> None:
    """
    Verify /api/v1/auth/refresh enforces cookie token validity, user active checks,
    Origin/Referer defense-in-depth (including documented missing-Origin behavior),
    and separate 30/min refresh rate limiting without affecting login limits.
    """
    user_id = uuid.uuid4()
    active_user = User(
        id=user_id,
        username="admin",
        email="admin@lanshield.local",
        password_hash=hash_password("AdminSecret123!"),
        role="admin",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    inactive_user = User(
        id=user_id,
        username="admin",
        email="admin@lanshield.local",
        password_hash=hash_password("AdminSecret123!"),
        role="admin",
        is_active=False,
        created_at=datetime.now(timezone.utc),
    )

    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    refresh_rate_limiter.reset()
    login_rate_limiter.reset()
    app.dependency_overrides[get_db_session] = override_db
    current_user_lookup = {"user": active_user}

    async def fake_get_user_by_id(_session, _uid):
        return current_user_lookup["user"]

    valid_refresh = create_refresh_token(user_id=str(user_id))
    wrong_type_access = create_access_token(
        user_id=str(user_id), username="admin", role="admin"
    )
    expired_refresh = jwt.encode(
        {
            "sub": str(user_id),
            "type": "refresh",
            "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
        },
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )

    try:
        with patch(
            "app.services.auth_service.get_user_by_id",
            side_effect=fake_get_user_by_id,
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                # 1. Valid cookie + same-origin Origin succeeds (200)
                same_origin_res = await client.post(
                    "/api/v1/auth/refresh",
                    headers={"Origin": "http://test"},
                    cookies={"lanshield_refresh_token": valid_refresh},
                )
                assert same_origin_res.status_code == 200
                assert "access_token" in same_origin_res.json()

                # 2. Valid cookie + configured dev CORS Origin succeeds (200)
                cors_origin_res = await client.post(
                    "/api/v1/auth/refresh",
                    headers={"Origin": "http://localhost:5173"},
                    cookies={"lanshield_refresh_token": valid_refresh},
                )
                assert cors_origin_res.status_code == 200

                # 3. Missing Origin (and missing Referer) is permitted for non-browser/test clients,
                #    while browsers remain protected by SameSite=Lax cookie policy
                no_origin_res = await client.post(
                    "/api/v1/auth/refresh",
                    cookies={"lanshield_refresh_token": valid_refresh},
                )
                assert no_origin_res.status_code == 200

                # 4. Disallowed Origins (`https://evil.example`, `null`) and disallowed Referer -> 403
                #    and must NOT consume refresh rate-limit budget
                for bad_headers in [
                    {"Origin": "https://evil.example"},
                    {"Origin": "null"},
                    {"Referer": "https://evil.example/steal.html"},
                ]:
                    bad_origin_res = await client.post(
                        "/api/v1/auth/refresh",
                        headers=bad_headers,
                        cookies={"lanshield_refresh_token": valid_refresh},
                    )
                    assert bad_origin_res.status_code == 403

                # 5. Missing, expired, malformed, and wrong-type cookies -> 401
                missing_res = await client.post(
                    "/api/v1/auth/refresh",
                    headers={"Origin": "http://test"},
                )
                assert missing_res.status_code == 401

                for bad_cookie in (expired_refresh, "not.a.jwt", wrong_type_access):
                    invalid_res = await client.post(
                        "/api/v1/auth/refresh",
                        headers={"Origin": "http://test"},
                        cookies={"lanshield_refresh_token": bad_cookie},
                    )
                    assert invalid_res.status_code == 401

                # 6. Inactive user rejected with 401
                current_user_lookup["user"] = inactive_user
                inactive_res = await client.post(
                    "/api/v1/auth/refresh",
                    headers={"Origin": "http://test"},
                    cookies={"lanshield_refresh_token": valid_refresh},
                )
                assert inactive_res.status_code == 401

                # 7. Separate refresh rate limiter allows 30/min and blocks 31st with 429
                refresh_rate_limiter.reset()
                current_user_lookup["user"] = active_user
                for _ in range(30):
                    ok_rl = await client.post(
                        "/api/v1/auth/refresh",
                        headers={"Origin": "http://test"},
                        cookies={"lanshield_refresh_token": valid_refresh},
                    )
                    assert ok_rl.status_code == 200

                blocked_rl = await client.post(
                    "/api/v1/auth/refresh",
                    headers={"Origin": "http://test"},
                    cookies={"lanshield_refresh_token": valid_refresh},
                )
                assert blocked_rl.status_code == 429

                # Login rate limiter stays independent from refresh rate limiter
                with patch(
                    "app.services.auth_service.get_user_by_username",
                    new=AsyncMock(return_value=active_user),
                ):
                    login_res = await client.post(
                        "/api/v1/auth/login",
                        json={"username": "admin", "password": "wrong"},
                    )
                    assert login_res.status_code == 401
    finally:
        refresh_rate_limiter.reset()
        login_rate_limiter.reset()
        app.dependency_overrides.clear()


async def test_refresh_endpoint_rejects_same_site_cross_origin_sibling_subdomain() -> None:
    """Same-site sibling subdomains must be rejected unless explicitly listed in CORS_ORIGINS."""
    user_id = uuid.uuid4()
    valid_refresh = create_refresh_token(user_id=str(user_id))

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://app.lanshield.local"
    ) as client:
        sibling_origin_res = await client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": "https://sub.lanshield.local"},
            cookies={"lanshield_refresh_token": valid_refresh},
        )
        assert sibling_origin_res.status_code == 403

        sibling_referer_res = await client.post(
            "/api/v1/auth/refresh",
            headers={"Referer": "https://sub.lanshield.local/attack.html"},
            cookies={"lanshield_refresh_token": valid_refresh},
        )
        assert sibling_referer_res.status_code == 403


def test_rate_limiter_bounds_tracked_keys_prunes_inactive_and_keeps_active_accurate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify periodic stale-key cleanup, bounded key tracking, accurate sliding windows
    for active clients, and isolation between login and refresh rate limiters.
    """
    clock = {"now": 1000.0}
    monkeypatch.setattr("app.core.rate_limit.time.monotonic", lambda: clock["now"])

    bounded = LoginRateLimiter(
        max_attempts=3,
        window_seconds=60,
        detail="Too many attempts",
        max_tracked_keys=5,
        cleanup_interval_seconds=10.0,
    )

    # Insert 7 distinct inactive client IPs inside the same cleanup interval -> capped at 5
    for idx in range(7):
        bounded.check_and_record(f"192.0.2.{idx}")

    assert len(bounded._attempts) == 5
    assert "192.0.2.0" not in bounded._attempts
    assert "192.0.2.1" not in bounded._attempts

    # Advance past the 60s window & cleanup interval; active client attempts must remain accurate
    clock["now"] = 1075.0
    bounded.check_and_record("198.51.100.10")

    # All 192.0.2.* entries are older than 60s and should have been pruned
    for idx in range(7):
        assert f"192.0.2.{idx}" not in bounded._attempts
    assert list(bounded._attempts.keys()) == ["198.51.100.10"]

    bounded.check_and_record("198.51.100.10")
    bounded.check_and_record("198.51.100.10")
    with pytest.raises(HTTPException) as exc_info:
        bounded.check_and_record("198.51.100.10")
    assert exc_info.value.status_code == 429

    # Verify default production singleton thresholds and bucket isolation
    assert login_rate_limiter is not refresh_rate_limiter
    assert password_change_rate_limiter is not login_rate_limiter
    assert password_change_rate_limiter is not refresh_rate_limiter
    assert login_rate_limiter._max_attempts == 10
    assert login_rate_limiter._window_seconds == 60
    assert refresh_rate_limiter._max_attempts == 30
    assert refresh_rate_limiter._window_seconds == 60
    assert password_change_rate_limiter._max_attempts == 5
    assert password_change_rate_limiter._window_seconds == 15 * 60


async def test_change_password_success_incorrect_current_auth_and_rollback() -> None:
    """
    Verify `PUT /api/v1/auth/password`:
    - Unauthenticated and inactive users receive HTTP 401.
    - Wrong current password returns HTTP 400 without modifying hash or committing audit.
    - Valid update hashes exact new password (without trimming), commits `auth.password_change`,
      and keeps active session valid.
    - Audit/DB failure triggers rollback and leaves password change uncommitted.
    """
    user_id = uuid.uuid4()
    initial_password = "OldStrongPassword!1"
    active_user = User(
        id=user_id,
        username="admin",
        email="admin@lanshield.local",
        password_hash=hash_password(initial_password),
        role="admin",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    inactive_user = User(
        id=user_id,
        username="admin",
        email="admin@lanshield.local",
        password_hash=hash_password(initial_password),
        role="admin",
        is_active=False,
        created_at=datetime.now(timezone.utc),
    )

    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    password_change_rate_limiter.reset()
    app.dependency_overrides[get_db_session] = override_db
    current_user_lookup = {"user": active_user}

    async def fake_get_user_by_id(_session, _uid):
        return current_user_lookup["user"]

    access_token = create_access_token(
        user_id=str(user_id), username="admin", role="admin"
    )
    headers = {"Authorization": f"Bearer {access_token}"}

    try:
        with (
            patch("app.api.deps.get_user_by_id", side_effect=fake_get_user_by_id),
            patch(
                "app.services.auth_service.record_audit_log",
                new=AsyncMock(),
            ) as mock_audit,
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                # 1. Unauthenticated / bad token -> 401
                unauth_res = await client.put(
                    "/api/v1/auth/password",
                    json={
                        "current_password": initial_password,
                        "new_password": "ValidNewPassword!2",
                    },
                )
                assert unauth_res.status_code == 401

                bad_tok_res = await client.put(
                    "/api/v1/auth/password",
                    headers={"Authorization": "Bearer not.a.valid.jwt"},
                    json={
                        "current_password": initial_password,
                        "new_password": "ValidNewPassword!2",
                    },
                )
                assert bad_tok_res.status_code == 401

                # 2. Inactive user -> 401
                current_user_lookup["user"] = inactive_user
                inactive_res = await client.put(
                    "/api/v1/auth/password",
                    headers=headers,
                    json={
                        "current_password": initial_password,
                        "new_password": "ValidNewPassword!2",
                    },
                )
                assert inactive_res.status_code == 401

                # 3. Incorrect current password -> 400, hash untouched, no audit log/commit
                current_user_lookup["user"] = active_user
                original_hash = active_user.password_hash
                wrong_res = await client.put(
                    "/api/v1/auth/password",
                    headers=headers,
                    json={
                        "current_password": "WrongCurrentPassword!",
                        "new_password": "ValidNewPassword!2",
                    },
                )
                assert wrong_res.status_code == 400
                assert wrong_res.json()["detail"] == "Current password is incorrect."
                assert active_user.password_hash == original_hash
                mock_audit.assert_not_awaited()
                mock_session.commit.assert_not_awaited()

                # 4. Successful update preserves leading/trailing characters, commits audit
                new_password_with_spaces = "  UpdatedPass!99  "
                ok_res = await client.put(
                    "/api/v1/auth/password",
                    headers=headers,
                    json={
                        "current_password": initial_password,
                        "new_password": new_password_with_spaces,
                    },
                )
                assert ok_res.status_code == 200
                assert ok_res.json() == {"message": "Password updated successfully."}
                assert verify_password(new_password_with_spaces, active_user.password_hash) is True
                assert verify_password(new_password_with_spaces.strip(), active_user.password_hash) is False
                assert verify_password(initial_password, active_user.password_hash) is False
                mock_audit.assert_awaited_once_with(
                    session=mock_session,
                    action="auth.password_change",
                    target_type="user",
                    user_id=user_id,
                    target_id=str(user_id),
                )
                mock_session.commit.assert_awaited_once()

                # 5. Rollback when audit/DB fails
                mock_session.commit.reset_mock()
                mock_session.rollback.reset_mock()
                mock_audit.side_effect = RuntimeError("DB write failure")
                with pytest.raises(RuntimeError, match="DB write failure"):
                    await client.put(
                        "/api/v1/auth/password",
                        headers=headers,
                        json={
                            "current_password": new_password_with_spaces,
                            "new_password": "AnotherStrongPassword!3",
                        },
                    )
                mock_session.rollback.assert_awaited_once()
                mock_session.commit.assert_not_awaited()
    finally:
        password_change_rate_limiter.reset()
        app.dependency_overrides.clear()


async def test_change_password_validation_and_redacts_submitted_passwords() -> None:
    """
    Ensure schema validation rejects short, whitespace-only, insufficient
    non-whitespace, identical, and >256 char passwords with HTTP 422 while never
    echoing submitted `current_password` or `new_password` values in responses.
    """
    user_id = uuid.uuid4()
    active_user = User(
        id=user_id,
        username="viewer",
        email=None,
        password_hash=hash_password("CurrentSecret!123"),
        role="viewer",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )

    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    password_change_rate_limiter.reset()
    app.dependency_overrides[get_db_session] = override_db
    access_token = create_access_token(
        user_id=str(user_id), username="viewer", role="viewer"
    )
    headers = {"Authorization": f"Bearer {access_token}"}

    invalid_cases = [
        ("CurrentSecret!123", "short1"),
        ("CurrentSecret!123", "        "),
        ("CurrentSecret!123", "   abc12   "),
        ("CurrentSecret!123", "CurrentSecret!123"),
        ("CurrentSecret!123", "X" * 257),
        ("", "ValidNewPassword!2"),
    ]

    try:
        with patch(
            "app.api.deps.get_user_by_id",
            new=AsyncMock(return_value=active_user),
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                for cur_pw, new_pw in invalid_cases:
                    res = await client.put(
                        "/api/v1/auth/password",
                        headers=headers,
                        json={"current_password": cur_pw, "new_password": new_pw},
                    )
                    assert res.status_code == 422
                    if cur_pw:
                        assert cur_pw not in res.text
                    if new_pw.strip():
                        assert new_pw not in res.text
                    assert '"input"' not in res.text
    finally:
        password_change_rate_limiter.reset()
        app.dependency_overrides.clear()


async def test_change_password_rate_limit_is_5_per_15_min_and_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify `PUT /api/v1/auth/password` enforces 5 attempts per 15 minutes per client
    IP independently from login/refresh limiters, and resets cleanly after 15 minutes.
    """
    clock = {"now": 5000.0}
    monkeypatch.setattr("app.core.rate_limit.time.monotonic", lambda: clock["now"])

    user_id = uuid.uuid4()
    active_user = User(
        id=user_id,
        username="admin",
        email=None,
        password_hash=hash_password("CurrentSecret!123"),
        role="admin",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )

    mock_session = AsyncMock()

    async def override_db():
        yield mock_session

    password_change_rate_limiter.reset()
    login_rate_limiter.reset()
    refresh_rate_limiter.reset()
    app.dependency_overrides[get_db_session] = override_db
    access_token = create_access_token(
        user_id=str(user_id), username="admin", role="admin"
    )
    headers = {"Authorization": f"Bearer {access_token}"}

    try:
        with (
            patch("app.api.deps.get_user_by_id", new=AsyncMock(return_value=active_user)),
            patch("app.services.auth_service.get_user_by_id", new=AsyncMock(return_value=active_user)),
            patch("app.services.auth_service.get_user_by_username", new=AsyncMock(return_value=active_user)),
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                for _ in range(5):
                    attempt = await client.put(
                        "/api/v1/auth/password",
                        headers=headers,
                        json={
                            "current_password": "WrongPassword!1",
                            "new_password": "ValidNewPassword!2",
                        },
                    )
                    assert attempt.status_code == 400

                blocked = await client.put(
                    "/api/v1/auth/password",
                    headers=headers,
                    json={
                        "current_password": "WrongPassword!1",
                        "new_password": "ValidNewPassword!2",
                    },
                )
                assert blocked.status_code == 429

                # Login and refresh limiters remain completely unaffected
                login_res = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "wrong"},
                )
                assert login_res.status_code == 401

                valid_refresh = create_refresh_token(user_id=str(user_id))
                refresh_res = await client.post(
                    "/api/v1/auth/refresh",
                    headers={"Origin": "http://test"},
                    cookies={"lanshield_refresh_token": valid_refresh},
                )
                assert refresh_res.status_code == 200

                # After 15 minutes + 1s, stale key window expires and attempts work again
                clock["now"] = 5000.0 + (15 * 60) + 1.0
                recovered = await client.put(
                    "/api/v1/auth/password",
                    headers=headers,
                    json={
                        "current_password": "WrongPassword!1",
                        "new_password": "ValidNewPassword!2",
                    },
                )
                assert recovered.status_code == 400
    finally:
        password_change_rate_limiter.reset()
        login_rate_limiter.reset()
        refresh_rate_limiter.reset()
        app.dependency_overrides.clear()
