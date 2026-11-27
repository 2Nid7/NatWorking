"""
Abstract interface for DNS filtering engine providers.

Keeping DNS filtering behind this contract ensures LANShield's application
services stay decoupled from Pi-hole's specific REST API details.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class DNSBlockingState:
    """Normalized blocking status returned by any DNS engine provider."""

    enabled: bool
    timer_seconds: Optional[int] = None


@dataclass(frozen=True)
class DNSSummaryStats:
    """Normalized DNS query and blocklist summary metrics."""

    total_queries: int
    blocked_queries: int
    percent_blocked: float
    domains_being_blocked: int
    active_clients: int


class DNSProvider(ABC):
    """Contract that any DNS filtering engine adapter (e.g., Pi-hole v6) implements."""

    @abstractmethod
    async def is_reachable(self) -> bool:
        """Check whether the DNS engine API is reachable and accepting auth."""
        raise NotImplementedError

    @abstractmethod
    async def get_blocking_status(self) -> DNSBlockingState:
        """Return whether network-wide DNS filtering is currently enabled or paused."""
        raise NotImplementedError

    @abstractmethod
    async def set_blocking(
        self, enabled: bool, timer_seconds: Optional[int] = None
    ) -> DNSBlockingState:
        """Enable or disable (optionally for a timed duration) DNS filtering."""
        raise NotImplementedError

    @abstractmethod
    async def get_summary_stats(self) -> DNSSummaryStats:
        """Retrieve overall DNS query counts, block rate, and active client count."""
        raise NotImplementedError

    @abstractmethod
    async def trigger_gravity_update(self) -> str:
        """Trigger a blocklist (Gravity) refresh inside the DNS engine."""
        raise NotImplementedError

    @abstractmethod
    async def close(self) -> None:
        """Release any underlying HTTP connection pools cleanly."""
        raise NotImplementedError
