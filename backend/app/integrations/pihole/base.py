"""
Abstract interface for DNS filtering engine providers.

Keeping DNS filtering behind this contract ensures LANShield's application
services stay decoupled from Pi-hole's specific REST API details.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import List, Literal, Optional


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
    allowed_queries: int
    forwarded_queries: int
    cached_queries: int
    percent_blocked: float
    unique_domains: int
    domains_being_blocked: int
    active_clients: int


@dataclass(frozen=True)
class DNSQueryRecord:
    """Normalized single DNS query log entry returned by the DNS engine."""

    query_id: Optional[int]
    timestamp: Optional[datetime]
    domain: str
    query_type: str
    status: str
    client_ip: Optional[str]
    client_name: Optional[str]
    reply_type: Optional[str]


@dataclass(frozen=True)
class DNSQueryPage:
    """Paginated collection of DNS query records and pagination metadata."""

    # Ordered list of normalized query entries for the requested page.
    queries: List[DNSQueryRecord]
    # Total DNS queries stored within Pi-hole's active query window.
    total_records: int
    # Total DNS queries matching the applied server-side filters.
    filtered_records: int
    # Optional Pi-hole cursor identifier returned for cursor-based pagination.
    cursor: Optional[int] = None
    # Oldest UTC timestamp currently available in Pi-hole's query buffer.
    earliest_timestamp: Optional[datetime] = None


@dataclass(frozen=True)
class DNSDomainRule:
    """Normalized exact allow or deny domain rule stored in the DNS engine."""

    domain: str
    rule_type: Literal["allow", "deny"]
    kind: Literal["exact", "regex"]
    comment: Optional[str]
    enabled: bool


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
    async def get_recent_queries(
        self,
        limit: int = 50,
        offset: int = 0,
        domain: Optional[str] = None,
        status: Optional[str] = None,
        client_ip: Optional[str] = None,
        from_ts: Optional[datetime] = None,
        until_ts: Optional[datetime] = None,
        cursor: Optional[int] = None,
    ) -> DNSQueryPage:
        """
        Retrieve paginated recent DNS queries with optional server-side filters.

        Args:
            limit: Maximum number of records to return.
            offset: Offset (`start`) for offset-based pagination.
            domain: Optional queried domain filter.
            status: Optional Pi-hole status filter (e.g., `FORWARDED`, `GRAVITY`).
            client_ip: Optional client IPv4 or IPv6 filter.
            from_ts: Optional inclusive start time (timezone-aware datetime).
            until_ts: Optional inclusive end time (timezone-aware datetime).
            cursor: Optional query cursor ID for stable pagination.
        """
        raise NotImplementedError

    @abstractmethod
    async def list_domain_rules(
        self, rule_type: Literal["allow", "deny"]
    ) -> List[DNSDomainRule]:
        """List exact allow or deny domain rules configured in the DNS engine."""
        raise NotImplementedError

    @abstractmethod
    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
    ) -> DNSDomainRule:
        """Add an exact allow or deny domain rule to the DNS engine."""
        raise NotImplementedError

    @abstractmethod
    async def remove_domain_rule(
        self, domain: str, rule_type: Literal["allow", "deny"]
    ) -> bool:
        """Remove an exact allow or deny domain rule. Returns False if not found."""
        raise NotImplementedError

    @abstractmethod
    async def trigger_gravity_update(self) -> str:
        """Trigger a blocklist (Gravity) refresh inside the DNS engine."""
        raise NotImplementedError

    @abstractmethod
    async def terminate_session(self) -> None:
        """Cleanly terminate any active authenticated session with the DNS engine."""
        raise NotImplementedError

    @abstractmethod
    async def close(self) -> None:
        """Terminate session if open and release HTTP connection pools cleanly."""
        raise NotImplementedError
