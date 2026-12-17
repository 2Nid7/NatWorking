"""
Lightweight in-memory sliding-window rate limiter for authentication protection.

Prevents rapid brute-force guessing against `/api/v1/auth/login` and excessive
session refresh traffic against `/api/v1/auth/refresh`.

Deployment Limitations:
    - Storage is in-process memory, so multi-worker deployments (`--workers > 1`)
      enforce per-worker rather than globally shared limits.
    - Client identification keys off `request.client.host`; behind a reverse proxy
      without trusted proxy client-IP forwarding, all clients share the proxy IP's
      rate-limit bucket.
"""

from collections import OrderedDict, deque
import time
from typing import Deque, Optional
from fastapi import HTTPException, Request, status


class LoginRateLimiter:
    """
    Bounded in-memory sliding-window rate limiter keyed by client IP address.

    Periodically prunes inactive expired client keys using monotonic scheduling
    and enforces an upper bound (`max_tracked_keys`) via LRU eviction so memory
    usage stays bounded without scanning all tracked IPs on every request.
    """

    def __init__(
        self,
        max_attempts: int = 10,
        window_seconds: int = 60,
        detail: str = "Too many login attempts. Please wait a minute and try again.",
        max_tracked_keys: int = 4096,
        cleanup_interval_seconds: Optional[float] = None,
    ) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._detail = detail
        self._max_tracked_keys = max(1, max_tracked_keys)
        self._cleanup_interval_seconds = (
            float(cleanup_interval_seconds)
            if cleanup_interval_seconds is not None
            else float(window_seconds)
        )
        self._attempts: OrderedDict[str, Deque[float]] = OrderedDict()
        self._next_cleanup_at = time.monotonic() + self._cleanup_interval_seconds

    def _prune_expired_keys(self, cutoff: float) -> None:
        """Delete client keys whose most recent timestamp fell outside the window."""
        stale_keys = [
            key
            for key, timestamps in self._attempts.items()
            if not timestamps or timestamps[-1] < cutoff
        ]
        for key in stale_keys:
            del self._attempts[key]

    def check_and_record(self, client_key: str) -> None:
        """Raise HTTP 429 if `client_key` exceeded allowed attempts in the window."""
        now = time.monotonic()
        cutoff = now - self._window_seconds

        # Run full inactive-key sweeps only on monotonic cleanup intervals.
        if now >= self._next_cleanup_at:
            self._prune_expired_keys(cutoff)
            self._next_cleanup_at = now + self._cleanup_interval_seconds

        timestamps = self._attempts.get(client_key)
        if timestamps is None:
            if len(self._attempts) >= self._max_tracked_keys:
                self._prune_expired_keys(cutoff)
                self._next_cleanup_at = now + self._cleanup_interval_seconds
                while len(self._attempts) >= self._max_tracked_keys:
                    self._attempts.popitem(last=False)
            timestamps = deque()
            self._attempts[client_key] = timestamps
        else:
            # Refresh LRU position for active clients.
            self._attempts.move_to_end(client_key)

        # Discard expired timestamps within this client's sliding window.
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()

        if len(timestamps) >= self._max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=self._detail,
            )

        timestamps.append(now)

    def reset(self) -> None:
        """Clear recorded attempts (useful between isolated automated tests)."""
        self._attempts.clear()
        self._next_cleanup_at = time.monotonic() + self._cleanup_interval_seconds


# Shared login limiter instance used by the auth router (10 attempts/min)
login_rate_limiter = LoginRateLimiter()

# Separate refresh limiter instance (30 attempts/min per client IP)
refresh_rate_limiter = LoginRateLimiter(
    max_attempts=30,
    window_seconds=60,
    detail="Too many token refresh attempts. Please wait a minute and try again.",
)

# Separate password-change limiter instance (5 attempts per 15 minutes per client IP)
password_change_rate_limiter = LoginRateLimiter(
    max_attempts=5,
    window_seconds=15 * 60,
    detail="Too many password change attempts. Please wait before trying again.",
)


def enforce_login_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing rate limiting per client IP on login."""
    client_ip = request.client.host if request.client else "unknown"
    login_rate_limiter.check_and_record(client_ip)


def enforce_refresh_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing rate limiting per client IP on token refresh."""
    client_ip = request.client.host if request.client else "unknown"
    refresh_rate_limiter.check_and_record(client_ip)


def enforce_password_change_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing rate limiting per client IP on password changes."""
    client_ip = request.client.host if request.client else "unknown"
    password_change_rate_limiter.check_and_record(client_ip)
