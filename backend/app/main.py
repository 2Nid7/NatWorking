"""
FastAPI application entry point for LANShield.

Creates the ASGI application instance, configures CORS for the React frontend,
and manages clean database engine shutdown on application exit.
"""

from contextlib import asynccontextmanager
from typing import AsyncIterator
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_v1_router
from app.core.config import settings
from app.db.session import engine
from app.integrations.pihole.client import pihole_adapter


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Manage startup and shutdown lifecycle events for FastAPI.

    Ensures database and Pi-hole HTTP client pools close cleanly when the server stops.
    """
    # Code before `yield` runs on startup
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
