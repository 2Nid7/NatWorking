"""
FastAPI application entry point for LANShield.

Creates the ASGI application instance, configures CORS for the React frontend,
and manages clean database engine shutdown on application exit.
"""

from contextlib import asynccontextmanager
import logging
from typing import AsyncIterator, Optional
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_v1_router
from app.core.config import Settings, settings
from app.core.logging import configure_logging
from app.db.seed import ensure_initial_admin
from app.db.session import AsyncSessionLocal, engine
from app.integrations.pihole.client import pihole_adapter
from app.web.spa import register_spa_hosting

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Manage startup and shutdown lifecycle events for FastAPI.

    Seeds the initial admin account if the users table is empty and closes
    database and Pi-hole HTTP client pools cleanly on shutdown.
    """
    try:
        async with AsyncSessionLocal() as session:
            await ensure_initial_admin(session)
    except Exception as exc:
        # Do not crash startup if migrations have not yet run or DB is temporarily down
        logger.warning("Skipping initial admin seed during startup: %s", exc)

    yield
    # Dispose pooled PostgreSQL and Pi-hole HTTP connections cleanly on shutdown
    await pihole_adapter.close()
    await engine.dispose()


def create_app(app_settings: Optional[Settings] = None) -> FastAPI:
    """
    Build and configure the FastAPI application instance.

    Accepts optional `app_settings` so production/development configurations
    can be tested cleanly without mutating global module state.
    """
    active_settings = app_settings or settings

    # Initialize console logging once (idempotent) before wiring FastAPI routes so
    # repeated `create_app()` calls in tests never stack duplicate log handlers.
    configure_logging(app_env=active_settings.APP_ENV)

    # Disable Swagger UI, ReDoc, and OpenAPI schema JSON by default in production so
    # unauthenticated visitors cannot inspect the complete backend route catalog.
    docs_enabled = bool(active_settings.ENABLE_API_DOCS)
    application = FastAPI(
        title=f"{active_settings.APP_NAME} API",
        description="Centralized network-wide DNS filtering management backend.",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    # Same-origin production hosting serves both UI and API from the same origin, so
    # browsers do not send cross-origin CORS preflights. Only attach CORSMiddleware
    # when explicit allowed origins are configured (e.g., Vite `:5173` in development);
    # leaving CORS_ORIGINS empty in production blocks arbitrary external origins safely.
    allowed_origins = active_settings.cors_origins_list
    if allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=allowed_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # Mount all version 1 API endpoints under /api/v1 first so API routes keep top priority.
    application.include_router(api_v1_router)

    # Register compiled React SPA static hosting only when SERVE_FRONTEND=True
    # (default in production; omitted in development where Vite serves on :5173).
    if active_settings.SERVE_FRONTEND:
        register_spa_hosting(application, active_settings.resolved_frontend_dist_dir)

    # Expose active per-instance settings cleanly on `app.state` for test inspection
    # (note: `lifespan` continues using module-level DB engine/seed singletons cleanly).
    application.state.settings = active_settings

    return application


# ASGI app instance consumed by Uvicorn
app = create_app()
