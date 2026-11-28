"""
FastAPI application entry point for LANShield.

Creates the ASGI application instance, configures CORS for the React frontend,
and manages clean database engine shutdown on application exit.
"""

from contextlib import asynccontextmanager
import logging
from typing import AsyncIterator
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_v1_router
from app.core.config import settings
from app.db.seed import ensure_initial_admin
from app.db.session import AsyncSessionLocal, engine
from app.integrations.pihole.client import pihole_adapter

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


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    application = FastAPI(
        title=f"{settings.APP_NAME} API",
        description="Centralized network-wide DNS filtering management backend.",
        version="0.1.0",
        lifespan=lifespan,
    )

    # Allow requests from the React development server configured in .env
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Mount all version 1 API endpoints under /api/v1
    application.include_router(api_v1_router)

    return application


# ASGI app instance consumed by Uvicorn
app = create_app()
