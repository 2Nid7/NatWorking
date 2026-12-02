"""
Comprehensive automated tests for Task W2.3:
FastAPI compiled React frontend static hosting, SPA fallback, API precedence,
missing/malformed build handling, and path traversal defenses.
"""

from datetime import datetime, timezone
import logging
from pathlib import Path
import secrets
from typing import Dict
from unittest.mock import AsyncMock, patch
import uuid
import httpx
import pytest

from app.core.config import Settings
from app.core.logging import (
    _LANSHIELD_HANDLER_ATTR,
    _NOISY_THIRD_PARTY_LOGGERS,
)
from app.core.security import hash_password
from app.db.session import get_db_session
from app.main import create_app
from app.models.user import User


def _strong_secret() -> str:
    """Create an in-memory random JWT secret satisfying production validation."""
    return secrets.token_urlsafe(32)


@pytest.fixture
def isolated_logging_state():
    """Snapshot and restore global Python logging state around each SPA test."""
    root_logger = logging.getLogger()
    app_logger = logging.getLogger("app")

    prev_root_level = root_logger.level
    prev_root_handlers = list(root_logger.handlers)
    prev_app_level = app_logger.level
    prev_app_propagate = app_logger.propagate
    prev_third_party = {
        name: logging.getLogger(name).level for name in _NOISY_THIRD_PARTY_LOGGERS
    }

    for handler in list(root_logger.handlers):
        if getattr(handler, _LANSHIELD_HANDLER_ATTR, False):
            root_logger.removeHandler(handler)

    try:
        yield
    finally:
        root_logger.handlers.clear()
        for handler in prev_root_handlers:
            root_logger.addHandler(handler)
        root_logger.setLevel(prev_root_level)
        app_logger.setLevel(prev_app_level)
        app_logger.propagate = prev_app_propagate
        for name, level in prev_third_party.items():
            logging.getLogger(name).setLevel(level)


def _create_dist_fixture(base_dir: Path) -> Dict[str, Path]:
    """Build a realistic temporary `dist/` directory alongside a sensitive sibling secret."""
    secret_outside_dist = base_dir / "secret.env"
    secret_outside_dist.write_text("TOP_SECRET_DO_NOT_EXPOSE=12345", encoding="utf-8")

    dist_dir = base_dir / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    index_file = dist_dir / "index.html"
    index_file.write_text(
        "<!doctype html><html><head><title>LANShield UI</title></head>"
        "<body><div id='root'>LANShield SPA</div></body></html>",
        encoding="utf-8",
    )
    js_file = assets_dir / "app-abc123.js"
    js_file.write_text("console.log('lanshield');", encoding="utf-8")
    css_file = assets_dir / "app-abc123.css"
    css_file.write_text("body { margin: 0; }", encoding="utf-8")

    favicon = dist_dir / "favicon.ico"
    favicon.write_bytes(b"\x00\x00\x01\x00favicon-bytes")
    manifest = dist_dir / "manifest.webmanifest"
    manifest.write_text('{"name":"LANShield"}', encoding="utf-8")

    return {
        "dist": dist_dir,
        "index": index_file,
        "js": js_file,
        "css": css_file,
        "favicon": favicon,
        "manifest": manifest,
        "outside_secret": secret_outside_dist,
    }


def _prod_app_with_dist(dist_dir: Path, *, enable_docs: bool = False):
    """Instantiate a production FastAPI app configured to serve `dist_dir`."""
    prod_settings = Settings(
        _env_file=None,
        APP_ENV="production",
        JWT_SECRET_KEY=_strong_secret(),
        SERVE_FRONTEND=True,
        FRONTEND_DIST_DIR=str(dist_dir),
        ENABLE_API_DOCS=enable_docs,
    )
    return create_app(prod_settings)


async def test_spa_root_and_login_support_get_and_head_with_no_cache(
    tmp_path: Path, isolated_logging_state: None
) -> None:
    """Covers tests 1 and 5: GET/HEAD `/` and `/login` return `index.html` and no-cache."""
    paths = _create_dist_fixture(tmp_path)
    app = _prod_app_with_dist(paths["dist"])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        for route in ("/", "/login"):
            get_res = await client.get(route)
            assert get_res.status_code == 200
            assert "text/html" in get_res.headers["content-type"]
            assert get_res.headers.get("cache-control") == "no-cache"
            assert "LANShield SPA" in get_res.text

            head_res = await client.head(route)
            assert head_res.status_code == 200
            assert "text/html" in head_res.headers["content-type"]
            assert head_res.headers.get("cache-control") == "no-cache"


async def test_static_assets_and_root_public_files_including_head_and_missing(
    tmp_path: Path, isolated_logging_state: None
) -> None:
    """
    Covers tests 2, 3, 4, and 16:
    - Valid JS/CSS in /assets served with GET and HEAD
    - Missing /assets/* returns 404 (not index.html)
    - Root public files (favicon.ico, manifest.webmanifest) served as files on GET & HEAD
    """
    paths = _create_dist_fixture(tmp_path)
    app = _prod_app_with_dist(paths["dist"])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        js_res = await client.get("/assets/app-abc123.js")
        assert js_res.status_code == 200
        assert "javascript" in js_res.headers["content-type"]
        assert "console.log('lanshield');" in js_res.text

        js_head = await client.head("/assets/app-abc123.js")
        assert js_head.status_code == 200
        assert "javascript" in js_head.headers["content-type"]

        css_res = await client.get("/assets/app-abc123.css")
        assert css_res.status_code == 200
        assert "text/css" in css_res.headers["content-type"]
        assert "margin: 0" in css_res.text

        missing_asset = await client.get("/assets/missing-chunk.js")
        assert missing_asset.status_code == 404
        assert "LANShield SPA" not in missing_asset.text

        fav_res = await client.get("/favicon.ico")
        assert fav_res.status_code == 200
        assert fav_res.content == b"\x00\x00\x01\x00favicon-bytes"

        fav_head = await client.head("/favicon.ico")
        assert fav_head.status_code == 200

        manifest_res = await client.get("/manifest.webmanifest")
        assert manifest_res.status_code == 200
        assert manifest_res.json() == {"name": "LANShield"}


async def test_frontend_routes_containing_dots_serve_spa_index(
    tmp_path: Path, isolated_logging_state: None
) -> None:
    """Covers test 6: React routes with domains or IPs (containing dots) serve index.html."""
    paths = _create_dist_fixture(tmp_path)
    app = _prod_app_with_dist(paths["dist"])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        for dotted_route in ("/domains/ads.example.com", "/devices/192.168.1.50"):
            res = await client.get(dotted_route)
            assert res.status_code == 200
            assert "text/html" in res.headers["content-type"]
            assert "LANShield SPA" in res.text


async def test_api_precedence_unknown_api_get_post_and_post_login(
    tmp_path: Path, isolated_logging_state: None
) -> None:
    """
    Covers tests 7, 8, 9, and 12:
    - Unknown /api/* GET and POST return JSON 404 (never index.html)
    - POST /login returns JSON 405 (never index.html)
    - Wrong method on an existing API route (/api/v1/health) still preserves 405
    - Disabled docs (/docs, /redoc, /openapi.json) return JSON 404 (never index.html)
    """
    paths = _create_dist_fixture(tmp_path)
    app = _prod_app_with_dist(paths["dist"], enable_docs=False)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        for api_path in ("/api", "/api/v1/does-not-exist", "/api/other/nested"):
            get_res = await client.get(api_path)
            assert get_res.status_code == 404
            assert get_res.headers["content-type"].startswith("application/json")
            assert get_res.json()["detail"] == "Not Found"
            assert "LANShield SPA" not in get_res.text

            post_res = await client.post(api_path, json={"probe": 1})
            assert post_res.status_code == 404
            assert post_res.headers["content-type"].startswith("application/json")
            assert post_res.json()["detail"] == "Not Found"
            assert "LANShield SPA" not in post_res.text

        post_login = await client.post("/login")
        assert post_login.status_code == 405
        assert "LANShield SPA" not in post_login.text

        wrong_method_health = await client.post("/api/v1/health")
        assert wrong_method_health.status_code == 405

        for doc_path in ("/docs", "/redoc", "/openapi.json"):
            doc_res = await client.get(doc_path)
            assert doc_res.status_code == 404
            assert doc_res.headers["content-type"].startswith("application/json")
            assert "LANShield SPA" not in doc_res.text


async def test_serve_frontend_false_disables_static_routes_while_api_works(
    tmp_path: Path, isolated_logging_state: None
) -> None:
    """Covers test 11: `SERVE_FRONTEND=False` does not serve SPA routes or assets."""
    paths = _create_dist_fixture(tmp_path)
    app = create_app(
        Settings(
            _env_file=None,
            APP_ENV="production",
            JWT_SECRET_KEY=_strong_secret(),
            SERVE_FRONTEND=False,
            FRONTEND_DIST_DIR=str(paths["dist"]),
        )
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/")).status_code == 404
        assert (await client.get("/login")).status_code == 404
        assert (await client.get("/assets/app-abc123.js")).status_code == 404

        with (
            patch(
                "app.api.v1.health.check_database_connection",
                new=AsyncMock(return_value=(True, "connected")),
            ),
            patch(
                "app.api.v1.health.pihole_adapter.is_reachable",
                new=AsyncMock(return_value=True),
            ),
        ):
            health_res = await client.get("/api/v1/health")
        assert health_res.status_code == 200


@pytest.mark.parametrize("malformed_mode", ["missing_dir", "empty_file", "directory_as_index", "corrupt_non_html"])
async def test_missing_or_malformed_frontend_build_degrades_gracefully_with_503(
    tmp_path: Path,
    malformed_mode: str,
    caplog: pytest.LogCaptureFixture,
    isolated_logging_state: None,
) -> None:
    """
    Covers tests 10 and 17: Missing or malformed `index.html` must warn cleanly,
    keep backend APIs alive, return JSON 503 on UI routes, and keep unknown API routes 404.
    """
    if malformed_mode == "missing_dir":
        target_dist = tmp_path / "nonexistent_dist"
    else:
        target_dist = tmp_path / f"dist_{malformed_mode}"
        target_dist.mkdir(parents=True, exist_ok=True)
        index_path = target_dist / "index.html"
        if malformed_mode == "empty_file":
            index_path.write_text("", encoding="utf-8")
        elif malformed_mode == "directory_as_index":
            index_path.mkdir()
        elif malformed_mode == "corrupt_non_html":
            index_path.write_bytes(b"\xff\xfe\xfdcorrupt-binary")

    with caplog.at_level(logging.WARNING, logger="app.web.spa"):
        app = _prod_app_with_dist(target_dist)

    assert "SERVE_FRONTEND is enabled" in caplog.text

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        ui_root = await client.get("/")
        assert ui_root.status_code == 503
        assert ui_root.headers["content-type"].startswith("application/json")
        assert "frontend build is unavailable" in ui_root.json()["detail"].lower()

        ui_login = await client.get("/login")
        assert ui_login.status_code == 503

        unknown_api = await client.get("/api/v1/unknown-endpoint")
        assert unknown_api.status_code == 404

        with (
            patch(
                "app.api.v1.health.check_database_connection",
                new=AsyncMock(return_value=(True, "connected")),
            ),
            patch(
                "app.api.v1.health.pihole_adapter.is_reachable",
                new=AsyncMock(return_value=True),
            ),
        ):
            health_res = await client.get("/api/v1/health")
        assert health_res.status_code == 200


@pytest.mark.parametrize(
    "traversal_path",
    [
        "/%2e%2e/secret.env",
        "/%252e%252e/secret.env",
        "/assets/%2e%2e/secret.env",
        "/assets/..%2f..%2fsecret.env",
        "/..%5csecret.env",
        "/..\\secret.env",
        "/subfolder/..%5c..%5csecret.env",
    ],
)
async def test_path_traversal_encoded_and_backslash_attempts_never_leak_files(
    tmp_path: Path, traversal_path: str, isolated_logging_state: None
) -> None:
    """
    Covers tests 13 and 14: Encoded, double-encoded, `/assets`-scoped, and
    Windows backslash traversal attempts must never read files outside `dist`.
    """
    paths = _create_dist_fixture(tmp_path)
    app = _prod_app_with_dist(paths["dist"])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        res = await client.get(traversal_path)
        assert res.status_code == 404
        assert "TOP_SECRET_DO_NOT_EXPOSE" not in res.text


async def test_existing_health_and_authentication_endpoints_work_with_spa_enabled(
    tmp_path: Path, isolated_logging_state: None
) -> None:
    """
    Covers test 15: Enabling SPA hosting preserves `/api/v1/health` and the
    `/api/v1/auth/login` -> `/api/v1/auth/me` authentication flow.
    """
    paths = _create_dist_fixture(tmp_path)
    app = _prod_app_with_dist(paths["dist"])

    fake_user = User(
        id=uuid.uuid4(),
        username="spa_admin",
        email="spa@lanshield.local",
        password_hash=hash_password("StrongSpaPass123!"),
        role="admin",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )

    async def override_db():
        yield AsyncMock()

    app.dependency_overrides[get_db_session] = override_db
    try:
        with (
            patch(
                "app.api.v1.health.check_database_connection",
                new=AsyncMock(return_value=(True, "connected")),
            ),
            patch(
                "app.api.v1.health.pihole_adapter.is_reachable",
                new=AsyncMock(return_value=True),
            ),
            patch(
                "app.services.auth_service.get_user_by_username",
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
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                health = await client.get("/api/v1/health")
                assert health.status_code == 200
                assert health.json()["status"] == "ok"

                login_res = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "spa_admin", "password": "StrongSpaPass123!"},
                )
                assert login_res.status_code == 200
                token_body = login_res.json()
                assert token_body["user"]["username"] == "spa_admin"

                me_res = await client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {token_body['access_token']}"},
                )
                assert me_res.status_code == 200
                assert me_res.json()["username"] == "spa_admin"

                # Still serve React UI at root on the same client
                root_res = await client.get("/")
                assert root_res.status_code == 200
                assert "LANShield SPA" in root_res.text
    finally:
        app.dependency_overrides.clear()
