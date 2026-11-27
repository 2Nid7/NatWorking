"""
DNS Filtering Management service layer.

Coordinates `DNSProvider` calls and maps normalized results into FastAPI
response schemas, keeping HTTP routes concise and focused on request handling.
"""

import asyncio
from typing import Optional

from app.integrations.pihole.base import DNSProvider
from app.schemas.dns import DNSStatusResponse, GravityRefreshResponse


class DNSService:
    """Orchestrates DNS filtering status, toggles, and Gravity updates."""

    def __init__(self, provider: DNSProvider) -> None:
        """Inject the active DNS engine adapter (e.g., `PiholeV6Adapter`)."""
        self._provider = provider

    async def get_status(self) -> DNSStatusResponse:
        """Fetch blocking state and summary metrics concurrently from the DNS engine."""
        # Run both read calls in parallel to reduce dashboard latency
        blocking, summary = await asyncio.gather(
            self._provider.get_blocking_status(),
            self._provider.get_summary_stats(),
        )

        return DNSStatusResponse(
            enabled=blocking.enabled,
            status="enabled" if blocking.enabled else "disabled",
            timer_seconds=blocking.timer_seconds,
            total_queries=summary.total_queries,
            blocked_queries=summary.blocked_queries,
            percent_blocked=summary.percent_blocked,
            domains_being_blocked=summary.domains_being_blocked,
            active_clients=summary.active_clients,
        )

    async def set_blocking(
        self, enabled: bool, duration_seconds: Optional[int] = None
    ) -> DNSStatusResponse:
        """Update DNS blocking state and return the refreshed status snapshot."""
        # Only forward duration_seconds when disabling/pausing filtering
        timer = duration_seconds if not enabled else None
        blocking = await self._provider.set_blocking(
            enabled=enabled,
            timer_seconds=timer,
        )
        summary = await self._provider.get_summary_stats()

        return DNSStatusResponse(
            enabled=blocking.enabled,
            status="enabled" if blocking.enabled else "disabled",
            timer_seconds=blocking.timer_seconds,
            total_queries=summary.total_queries,
            blocked_queries=summary.blocked_queries,
            percent_blocked=summary.percent_blocked,
            domains_being_blocked=summary.domains_being_blocked,
            active_clients=summary.active_clients,
        )

    async def refresh_gravity(self) -> GravityRefreshResponse:
        """Trigger a Pi-hole Gravity update and return a clean confirmation."""
        summary_line = await self._provider.trigger_gravity_update()
        return GravityRefreshResponse(status="ok", message=summary_line)
