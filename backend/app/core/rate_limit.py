"""
Lightweight in-memory sliding-window rate limiter for login protection.

Prevents rapid brute-force password guessing against `/api/v1/auth/login`.
"""

from collections import defaultdict, deque
import time
from typing import Deque, Dict
from fastapi import HTTPException, Request, status


class LoginRateLimiter:
    """Tracks recent login timestamps per client IP address."""

    def __init__(self, max_attempts: int = 10, window_seconds: int = 60) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._attempts: Dict[str, Deque[float]] = defaultdict(deque)

    def check_and_record(self, client_key: str) -> None:
        """Raise HTTP 429 if `client_key` exceeded allowed attempts in the window."""
        now = time.monotonic()
        cutoff = now - self._window_seconds
        timestamps = self._attempts[client_key]

        # Discard attempts older than the sliding window
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()

        if len(timestamps) >= self._max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts. Please wait a minute and try again.",
            )

        timestamps.append(now)

    def reset(self) -> None:
        """Clear recorded attempts (useful between isolated automated tests)."""
        self._attempts.clear()


# Shared login limiter instance used by the auth router
login_rate_limiter = LoginRateLimiter()


def enforce_login_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing rate limiting per client IP on login."""
    client_ip = request.client.host if request.client else "unknown"
    login_rate_limiter.check_and_record(client_ip)
