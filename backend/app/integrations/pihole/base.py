"""
Abstract interface for DNS filtering engine providers.

Keeping DNS filtering behind this contract ensures LANShield's application
services stay decoupled from Pi-hole's specific REST API details.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, List, Literal, Optional, Sequence

# Sentinel distinguishing an omitted optional argument from explicit `None`.
_UNSET: Any = object()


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
class DNSTopDomainEntry:
    """Normalized top queried domain entry returned by the DNS engine."""

    domain: str
    count: int


@dataclass(frozen=True)
class DNSTopClientEntry:
    """Normalized top querying client entry returned by the DNS engine."""

    ip: str
    name: Optional[str]
    count: int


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
    """Normalized allow or deny domain rule stored in the DNS engine."""

    domain: str
    rule_type: Literal["allow", "deny"]
    kind: Literal["exact", "regex"]
    comment: Optional[str]
    enabled: bool
    # Pi-hole group IDs this rule applies to (empty default keeps legacy callers intact).
    groups: List[int] = field(default_factory=list)


@dataclass(frozen=True)
class PiholeGroup:
    """Normalized Pi-hole v6 policy group returned by `/api/groups`."""

    # Pi-hole internal integer group ID (0 is the built-in Default group).
    id: Optional[int]
    # Unique Pi-hole group name.
    name: str
    # Optional descriptive comment stored on the group.
    comment: Optional[str] = None
    # True when rules attached to this group are active.
    enabled: bool = True


@dataclass(frozen=True)
class PiholeClient:
    """Normalized Pi-hole v6 client assignment returned by `/api/clients`."""

    # Pi-hole internal integer client row ID.
    id: Optional[int]
    # Client matcher (IPv4, IPv6, MAC address, hostname, or interface name).
    client: str
    # Optional administrator comment stored on the client.
    comment: Optional[str] = None
    # Assigned Pi-hole group IDs (`[]` = no blocking groups; `[0]` = Default group).
    groups: List[int] = field(default_factory=list)
    # Optional read-only hostname resolved by Pi-hole when client is an IP.
    name: Optional[str] = None


@dataclass(frozen=True)
class PiholeFilterList:
    """Normalized Pi-hole v6 blocklist or allowlist returned by `/api/lists`."""

    # Pi-hole internal integer list row ID.
    id: Optional[int]
    # Subscription URL of the adlist or allowlist.
    address: str
    # List polarity (`block` or `allow`).
    list_type: Literal["allow", "block"]
    # Optional administrator comment stored on the list.
    comment: Optional[str] = None
    # Pi-hole group IDs subscribing to this list.
    groups: List[int] = field(default_factory=list)
    # True when this list is included in Gravity updates.
    enabled: bool = True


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

    async def get_top_domains(
        self,
        blocked: bool = False,
        count: int = 10,
    ) -> List[DNSTopDomainEntry]:
        """
        Retrieve the most frequently queried permitted or blocked domains.

        Args:
            blocked: When False (default), return top permitted domains; when
                True, return top blocked domains.
            count: Maximum number of domain entries to return (1 through 100).

        Kept non-abstract with a `NotImplementedError` default so existing
        provider test fakes remain compatible without forced updates.
        """
        raise NotImplementedError

    async def get_top_clients(
        self,
        blocked: bool = False,
        count: int = 10,
    ) -> List[DNSTopClientEntry]:
        """
        Retrieve top querying clients ranked by total or blocked DNS queries.

        Args:
            blocked: When False (default), rank by total queries; when True,
                rank by blocked queries.
            count: Maximum number of client entries to return (1 through 100).

        Kept non-abstract with a `NotImplementedError` default so existing
        provider test fakes remain compatible without forced updates.
        """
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
        self,
        rule_type: Literal["allow", "deny"],
        kind: Literal["exact", "regex"] = "exact",
        group_id: Optional[int] = None,
    ) -> List[DNSDomainRule]:
        """List allow or deny domain rules (exact or regex), optionally filtered by group."""
        raise NotImplementedError

    @abstractmethod
    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
        kind: Literal["exact", "regex"] = "exact",
        groups: Optional[Sequence[int]] = None,
        enabled: bool = True,
    ) -> DNSDomainRule:
        """Add an exact or regex allow/deny domain rule scoped to optional group IDs."""
        raise NotImplementedError

    async def update_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        kind: Literal["exact", "regex"] = "exact",
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
        new_rule_type: Optional[Literal["allow", "deny"]] = None,
        new_kind: Optional[Literal["exact", "regex"]] = None,
    ) -> DNSDomainRule:
        """
        Update a domain rule while preserving omitted fields (type, kind, comment, groups, enabled).

        Defined as an optional extension method so read/filter-only test fakes remain compatible.
        """
        raise NotImplementedError

    @abstractmethod
    async def remove_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        kind: Literal["exact", "regex"] = "exact",
    ) -> bool:
        """Remove an exact or regex allow/deny domain rule. Returns False if not found."""
        raise NotImplementedError

    # ------------------------------------------------------------------
    # Group, Client, and List Management Contracts (Step 9.6.2)
    # Kept non-abstract with NotImplementedError defaults so existing DNS/activity
    # test fakes (`FakeDNSProvider`, `InMemoryQueryDNSProvider`) do not break.
    # ------------------------------------------------------------------

    async def list_groups(self) -> List[PiholeGroup]:
        """List all Pi-hole policy groups configured in the DNS engine."""
        raise NotImplementedError

    async def get_group(self, name: str) -> Optional[PiholeGroup]:
        """Retrieve a single Pi-hole policy group by name, or None if absent."""
        raise NotImplementedError

    async def create_group(
        self,
        name: str,
        comment: Optional[str] = None,
        enabled: bool = True,
    ) -> PiholeGroup:
        """Create a new Pi-hole policy group."""
        raise NotImplementedError

    async def update_group(
        self,
        current_name: str,
        new_name: Optional[str] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
    ) -> PiholeGroup:
        """Update a Pi-hole policy group while preserving omitted properties."""
        raise NotImplementedError

    async def delete_group(self, name: str) -> bool:
        """Delete a Pi-hole policy group by name. Returns False if not found."""
        raise NotImplementedError

    async def list_clients(self) -> List[PiholeClient]:
        """List all Pi-hole client enrollments configured in the DNS engine."""
        raise NotImplementedError

    async def get_client(self, client: str) -> Optional[PiholeClient]:
        """Retrieve a single Pi-hole client enrollment, or None if absent."""
        raise NotImplementedError

    async def create_client(
        self,
        client: str,
        groups: Optional[Sequence[int]] = None,
        comment: Optional[str] = None,
    ) -> PiholeClient:
        """Create a Pi-hole client enrollment (`groups=None` defaults to `[0]`; `groups=[]` means none)."""
        raise NotImplementedError

    async def update_client(
        self,
        client: str,
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
    ) -> PiholeClient:
        """Update a Pi-hole client while preserving omitted `comment` or `groups`."""
        raise NotImplementedError

    async def delete_client(self, client: str) -> bool:
        """Delete a Pi-hole client enrollment. Returns False if not found."""
        raise NotImplementedError

    async def list_filter_lists(
        self, list_type: Optional[Literal["allow", "block"]] = None
    ) -> List[PiholeFilterList]:
        """List Pi-hole blocklists and/or allowlists."""
        raise NotImplementedError

    async def create_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Optional[str] = None,
        enabled: bool = True,
    ) -> PiholeFilterList:
        """Add a Pi-hole blocklist or allowlist URL."""
        raise NotImplementedError

    async def update_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
    ) -> PiholeFilterList:
        """Update a Pi-hole blocklist or allowlist while preserving omitted properties."""
        raise NotImplementedError

    async def delete_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
    ) -> bool:
        """Delete a Pi-hole blocklist or allowlist. Returns False if not found."""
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
