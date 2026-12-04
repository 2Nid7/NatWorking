"""
PostgreSQL database preparation using SQLAlchemy 2.0 (async).

Sets up the async database engine, session factory, declarative base for future
ORM models, and a real connectivity check helper used by the health endpoint.
"""

from typing import AsyncIterator, Optional, Tuple
from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings


class Base(DeclarativeBase):
    """Base class that all future SQLAlchemy ORM models will inherit from."""

    pass


def create_db_resources(
    database_url: str,
    *,
    echo: bool = False,
) -> Tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """
    Create an independent async SQLAlchemy engine and matching session factory.

    Intended for application-scoped database ownership (for example, attaching
    both objects to `app.state` during FastAPI lifespan startup). The caller
    owns the returned `AsyncEngine` and must dispose of it cleanly with
    `await engine.dispose()` on shutdown.

    Args:
        database_url: Explicit async SQLAlchemy connection string
            (e.g., `postgresql+asyncpg://...`).
        echo: Whether SQLAlchemy should echo executed SQL statements.

    Returns:
        Tuple[AsyncEngine, async_sessionmaker[AsyncSession]]: A new async engine
        configured with `pool_pre_ping=True` and an `async_sessionmaker` bound
        to that engine with `expire_on_commit=False`.
    """
    if not database_url or not database_url.strip():
        raise ValueError("database_url must not be empty.")

    # `pool_pre_ping=True` verifies stale connections before running queries
    db_engine = create_async_engine(
        database_url,
        echo=echo,
        pool_pre_ping=True,
    )
    # Bind a dedicated session factory to this engine so sessions stay app-scoped
    session_factory = async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    return db_engine, session_factory


# Module-level engine and session factory kept for backward compatibility during
# incremental migration and non-lifespan test transports.
engine, AsyncSessionLocal = create_db_resources(
    settings.database_url,
    echo=(settings.APP_ENV == "development"),
)


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """
    FastAPI dependency yielding an async PostgreSQL session per HTTP request.

    Prefers the application-scoped `request.app.state.db_session_factory` when
    available, and falls back to the module-level `AsyncSessionLocal` factory
    so routes and tests that bypass lifespan continue working seamlessly.
    Automatically closes the session when the request finishes.
    """
    # Resolve app-scoped state defensively in case lifespan has not populated it
    app_state = getattr(getattr(request, "app", None), "state", None)
    session_factory: Optional[async_sessionmaker[AsyncSession]] = getattr(
        app_state, "db_session_factory", None
    )
    active_factory = session_factory if session_factory is not None else AsyncSessionLocal
    async with active_factory() as session:
        yield session


async def check_database_connection(
    db_engine: Optional[AsyncEngine] = None,
) -> Tuple[bool, str]:
    """
    Execute a lightweight `SELECT 1` query against PostgreSQL.

    Args:
        db_engine: Optional application-scoped `AsyncEngine` to probe. When
            omitted or `None`, falls back to the module-level `engine`.

    Returns:
        Tuple[bool, str]: `(True, "connected")` if PostgreSQL responds,
        otherwise `(False, error_message)` without raising an unhandled error.
    """
    # Prefer the explicitly supplied engine; fall back to module-level engine otherwise
    active_engine = db_engine if db_engine is not None else engine
    try:
        # Open a temporary connection from the pool and run a trivial SQL check
        async with active_engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
        return True, "connected"
    except Exception as exc:
        # Return the failure reason cleanly so health checks stay informative
        return False, f"disconnected ({type(exc).__name__})"
