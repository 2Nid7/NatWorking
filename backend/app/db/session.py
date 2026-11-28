"""
PostgreSQL database preparation using SQLAlchemy 2.0 (async).

Sets up the async database engine, session factory, declarative base for future
ORM models, and a real connectivity check helper used by the health endpoint.
"""

from typing import AsyncIterator, Tuple
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings


class Base(DeclarativeBase):
    """Base class that all future SQLAlchemy ORM models will inherit from."""

    pass


# Create the asynchronous SQLAlchemy engine connected to PostgreSQL via asyncpg
# `pool_pre_ping=True` verifies stale connections before running queries
engine = create_async_engine(
    settings.database_url,
    echo=(settings.APP_ENV == "development"),
    pool_pre_ping=True,
)

# Factory function that produces async database sessions for request handlers
AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """
    FastAPI dependency yielding an async PostgreSQL session per HTTP request.

    Automatically closes the session when the request finishes.
    """
    async with AsyncSessionLocal() as session:
        yield session


async def check_database_connection() -> Tuple[bool, str]:
    """
    Execute a lightweight `SELECT 1` query against PostgreSQL.

    Returns:
        Tuple[bool, str]: `(True, "connected")` if PostgreSQL responds,
        otherwise `(False, error_message)` without raising an unhandled error.
    """
    try:
        # Open a temporary connection from the pool and run a trivial SQL check
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
        return True, "connected"
    except Exception as exc:
        # Return the failure reason cleanly so health checks stay informative
        return False, f"disconnected ({type(exc).__name__})"
