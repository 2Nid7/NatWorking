"""
FastAPI application entry point for LANShield.

Creates the ASGI application instance, configures CORS for the React frontend,
and manages application-scoped database and Pi-hole resources across FastAPI's
startup/shutdown lifespan without relying on shared global pools.
"""

from contextlib import asynccontextmanager
import logging
from typing import AsyncIterator, Optional
from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.v1.router import api_v1_router
from app.core.config import Settings, settings
from app.core.logging import configure_logging
from app.db.seed import ensure_initial_admin
from app.db.session import create_db_resources
from app.integrations.pihole.client import PiholeV6Adapter
from app.web.spa import register_spa_hosting

logger = logging.getLogger(__name__)


async def _cleanup_app_resources(
    application: FastAPI,
    db_engine: Optional[AsyncEngine],
    pihole_client: Optional[PiholeV6Adapter],
) -> None:
    """
    Independently close any app-scoped resources created during startup.

    Each resource is cleaned up in its own try/except block so a failure while
    closing Pi-hole HTTP connections never prevents PostgreSQL pool disposal,
    and vice versa. Exceptions are logged rather than re-raised so cleanup
    errors never mask application exceptions from the lifespan body.
    """
    if pihole_client is not None:
        try:
            await pihole_client.close()
        except Exception as exc:
            logger.exception(
                "Failed to close app-scoped Pi-hole adapter during shutdown (%s).",
                type(exc).__name__,
            )

    if db_engine is not None:
        try:
            await db_engine.dispose()
        except Exception as exc:
            logger.exception(
                "Failed to dispose app-scoped database engine during shutdown (%s).",
                type(exc).__name__,
            )

    # Reset app.state references so no closed pools remain attached after shutdown
    application.state.pihole_adapter = None
    application.state.db_session_factory = None
    application.state.db_engine = None


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """
    Manage startup and shutdown lifecycle events for a FastAPI app instance.

    Resources are created inside `lifespan` (rather than at module import or
    during `create_app()`) so each application owns isolated connection pools
    bound to the active event loop, supports repeated lifespan runs, and never
    leaks or mutates shared module singletons.
    """
    active_settings: Settings = getattr(application.state, "settings", settings)
    db_engine: Optional[AsyncEngine] = None
    pihole_client: Optional[PiholeV6Adapter] = None

    try:
        # Step 1: Create app-scoped PostgreSQL engine and session factory
        db_session_factory = None
        try:
            db_engine, db_session_factory = create_db_resources(
                active_settings.database_url,
                echo=(active_settings.APP_ENV == "development"),
            )
            application.state.db_engine = db_engine
            application.state.db_session_factory = db_session_factory
        except Exception as exc:
            # Log exception type only so credentials inside database_url never appear in logs
            logger.warning(
                "Database resource initialization failed during startup (%s); "
                "continuing without app-scoped database pool.",
                type(exc).__name__,
            )

        # Step 2: Attempt initial admin seed without running automatic Alembic migrations
        if db_session_factory is not None:
            try:
                async with db_session_factory() as session:
                    await ensure_initial_admin(session, app_settings=active_settings)
            except Exception as exc:
                # Do not crash startup if migrations have not yet run or DB is temporarily down
                logger.warning(
                    "Skipping initial admin seed during startup (%s).",
                    type(exc).__name__,
                )

        # Step 3: Create app-scoped Pi-hole REST adapter (does not require live Pi-hole at boot)
        try:
            pihole_client = PiholeV6Adapter(
                base_url=active_settings.PIHOLE_BASE_URL,
                api_password=active_settings.PIHOLE_API_PASSWORD,
            )
            application.state.pihole_adapter = pihole_client
        except Exception as exc:
            # Log exception type only to avoid exposing PIHOLE_API_PASSWORD in startup logs
            logger.warning(
                "Pi-hole adapter initialization failed during startup (%s); "
                "continuing without app-scoped Pi-hole client.",
                type(exc).__name__,
            )

        yield
    finally:
        # Clean up whichever app-scoped resources were successfully initialized
        await _cleanup_app_resources(application, db_engine, pihole_client)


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

    @application.exception_handler(RequestValidationError)
    async def sanitized_validation_exception_handler(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        """
        Return HTTP 422 validation errors without echoing raw submitted `input` values.

        Stripping `input` prevents passwords (such as `current_password` and
        `new_password`) or malformed JSON payloads from leaking back in error JSON.
        """
        sanitized_errors = []
        for err in exc.errors():
            entry = {k: v for k, v in err.items() if k != "input"}
            if isinstance(entry.get("ctx"), dict):
                entry["ctx"] = {
                    ctx_k: str(ctx_v) if isinstance(ctx_v, Exception) else ctx_v
                    for ctx_k, ctx_v in entry["ctx"].items()
                }
            sanitized_errors.append(jsonable_encoder(entry))
        return JSONResponse(
            status_code=getattr(
                status,
                "HTTP_422_UNPROCESSABLE_CONTENT",
                status.HTTP_422_UNPROCESSABLE_ENTITY,
            ),
            content={"detail": sanitized_errors},
        )

    # Register compiled React SPA static hosting only when SERVE_FRONTEND=True
    # (default in production; omitted in development where Vite serves on :5173).
    if active_settings.SERVE_FRONTEND:
        register_spa_hosting(application, active_settings.resolved_frontend_dist_dir)

    # Expose active settings on `app.state` and leave runtime resource slots empty until
    # `lifespan` starts so `create_app()` stays free of connection-pool side effects.
    application.state.settings = active_settings
    application.state.db_engine = None
    application.state.db_session_factory = None
    application.state.pihole_adapter = None

    return application


# ASGI app instance consumed by Uvicorn
app = create_app()
