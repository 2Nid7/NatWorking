"""
Safe static asset and Single-Page Application (SPA) hosting helpers for FastAPI.

Serves Vite's compiled `dist/` bundle (`/assets/*`, root public files, and
`index.html` client-side route fallback) strictly after API routers so
unmatched `/api/*` requests always receive JSON 404 responses and filesystem
path traversal is impossible.
"""

import logging
from pathlib import Path
from typing import Any, List
from urllib.parse import unquote

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.routing import Match

logger = logging.getLogger(__name__)

# HTTP methods handled by the explicit API fallback catcher so POST/PUT/DELETE/etc.
# to unknown `/api/*` paths return JSON 404 rather than matching a GET-only SPA route (405).
_API_FALLBACK_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]

# Reserved non-SPA exact paths and prefixes that must never fall back to `index.html`.
_RESERVED_EXACT_PATHS = frozenset({"api", "assets", "docs", "redoc", "openapi.json"})
_RESERVED_PREFIXES = ("api/", "assets/", "docs/", "redoc/")


def _is_valid_index_file(index_file: Path) -> bool:
    """
    Verify compiled `index.html` exists as a non-empty, valid UTF-8 HTML document.

    Prevents runtime HTTP 500 crashes when `index.html` is missing, replaced by a
    directory, empty (0 bytes), or corrupted.
    """
    if not index_file.is_file():
        return False
    try:
        content = index_file.read_text(encoding="utf-8", errors="strict").strip()
    except (OSError, UnicodeDecodeError):
        return False
    if not content:
        return False
    return "<html" in content.lower()


def _contains_traversal_segment(raw_path: str) -> bool:
    """
    Detect raw, percent-encoded, double-encoded, or Windows backslash traversal attempts.
    """
    decoded_once = unquote(raw_path)
    for variant in (raw_path, decoded_once):
        if "\x00" in variant or "\\" in variant:
            return True
        if ".." in variant.split("/"):
            return True
    return False


def _resolve_safe_public_file(dist_root: Path, relative_path: str) -> Path | None:
    """
    Resolve a root-level or static public file strictly inside `dist_root`.

    Returns:
        Resolved `Path` if it points to an existing regular file contained within
        `dist_root`, otherwise `None`.
    """
    if not relative_path or _contains_traversal_segment(relative_path):
        return None

    candidate = (dist_root / relative_path).resolve()
    # Enforce filesystem containment after symlink/relative normalization (`is_relative_to`)
    # so crafted paths can never escape `frontend/dist` to read `.env` or backend code.
    if candidate == dist_root or not candidate.is_relative_to(dist_root):
        return None
    if candidate.is_file():
        return candidate
    return None


def _is_reserved_non_spa_path(cleaned_path: str) -> bool:
    """Return True for API, asset, or doc paths that must never serve `index.html`."""
    return cleaned_path in _RESERVED_EXACT_PATHS or cleaned_path.startswith(_RESERVED_PREFIXES)


def register_spa_hosting(application: FastAPI, dist_dir: Path) -> None:
    """
    Register safe static hosting and SPA history fallback routes on `application`.

    Route registration order matters critically in FastAPI/Starlette:
        1. All `/api/v1/*` routes were already registered before calling this helper.
        2. An explicit `/api` + `/api/{api_path:path}` fallback ensures unknown API calls
           return JSON 404 across all HTTP methods (while preserving 405 on real API paths).
        3. `/assets` mounts Vite's hashed JS/CSS bundle directory when present.
        4. Finally, GET/HEAD SPA fallback serves root public files or `index.html`.
    """
    dist_root = dist_dir.resolve()
    index_file = dist_root / "index.html"
    assets_dir = dist_root / "assets"

    # Snapshot pre-existing routes so `unknown_api_fallback` can still honor HTTP 405
    # when a real endpoint like `/api/v1/auth/login` receives a disallowed HTTP method.
    registered_api_routes: List[Any] = list(application.routes)

    # Warn cleanly if `SERVE_FRONTEND=True` but `dist/index.html` is absent/malformed;
    # keep backend APIs running (Option B) and respond with JSON 503 on UI requests.
    if not _is_valid_index_file(index_file):
        logger.warning(
            "SERVE_FRONTEND is enabled, but a valid compiled React build was not found at "
            "'%s'. Backend API endpoints remain active; UI routes will return HTTP 503 until "
            "'npm run build' runs inside frontend/.",
            index_file,
        )

    @application.api_route(
        "/api",
        methods=_API_FALLBACK_METHODS,
        include_in_schema=False,
    )
    @application.api_route(
        "/api/{api_path:path}",
        methods=_API_FALLBACK_METHODS,
        include_in_schema=False,
    )
    async def unknown_api_fallback(request: Request, api_path: str = "") -> Response:
        """
        Ensure unmatched `/api/*` requests always return JSON 404 instead of SPA HTML,
        while preserving HTTP 405 Method Not Allowed on real API paths.
        """
        matched_real_path = False
        partial_methods: List[str] = []
        for route in registered_api_routes:
            match, _ = route.matches(request.scope)
            if match == Match.PARTIAL:
                matched_real_path = True
                if getattr(route, "methods", None):
                    partial_methods.extend(sorted(route.methods))

        if matched_real_path:
            headers = (
                {"Allow": ", ".join(dict.fromkeys(partial_methods))}
                if partial_methods
                else None
            )
            raise HTTPException(
                status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
                detail="Method Not Allowed",
                headers=headers,
            )

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not Found",
        )

    # Mount Vite's compiled `/assets/*` bundle directory only when it exists on disk
    # (`check_dir=True` would fail startup if missing). When absent, `_RESERVED_PREFIXES`
    # below still guarantees `/assets/*` returns JSON 404 cleanly instead of HTML.
    if assets_dir.is_dir():
        application.mount(
            "/assets",
            StaticFiles(directory=str(assets_dir)),
            name="frontend-assets",
        )

    @application.api_route(
        "/",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    @application.api_route(
        "/{full_path:path}",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    async def serve_spa_or_public_file(full_path: str = "") -> Response:
        """
        Serve compiled root public files directly or fall back to React `index.html`.
        """
        cleaned_path = full_path.lstrip("/")

        # Reject reserved backend/asset/disabled-doc paths immediately as JSON 404.
        if _is_reserved_non_spa_path(cleaned_path):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not Found",
            )

        # Reject raw, percent-encoded, or backslash path traversal attempts cleanly.
        if cleaned_path and _contains_traversal_segment(cleaned_path):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not Found",
            )

        # Serve real root-level public files (e.g., favicon.ico, manifest.webmanifest) when present.
        if cleaned_path:
            safe_file = _resolve_safe_public_file(dist_root, cleaned_path)
            if safe_file is not None:
                return FileResponse(safe_file)

        # Graceful Option B degradation when `dist/index.html` is missing or malformed.
        if not _is_valid_index_file(index_file):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "detail": (
                        "LANShield frontend build is unavailable. "
                        "Build the frontend ('npm run build') or verify FRONTEND_DIST_DIR."
                    )
                },
            )

        # Return `index.html` with `Cache-Control: no-cache` so upgraded asset chunk hashes
        # take effect immediately without stale browser HTML caching.
        return FileResponse(
            index_file,
            media_type="text/html",
            headers={"Cache-Control": "no-cache"},
        )
