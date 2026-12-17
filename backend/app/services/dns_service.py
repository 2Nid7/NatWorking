"""
DNS Filtering Management service layer.

Coordinates `DNSProvider` calls and maps normalized results into FastAPI
response schemas, keeping HTTP routes concise and focused on request handling.
"""

import asyncio
from datetime import datetime
from typing import Any, Literal, Optional, Sequence

from app.integrations.pihole.base import _UNSET, DNSProvider, PiholeFilterList
from app.integrations.pihole.exceptions import PiholeNotFoundError
from app.schemas.dns import (
    DNSHealthResponse,
    DNSQueryEntryResponse,
    DNSQueryListResponse,
    DNSStatsResponse,
    DNSStatusResponse,
    DNSTopClientItem,
    DNSTopClientsResponse,
    DNSTopDomainItem,
    DNSTopDomainsResponse,
    DomainRuleListResponse,
    DomainRuleResponse,
    FilterListListResponse,
    FilterListResponse,
    GravityRefreshResponse,
    filter_list_addresses_match,
    validate_list_address,
)


class DNSService:
    """Orchestrates DNS filtering status, stats, queries, toggles, and rules."""

    def __init__(self, provider: DNSProvider) -> None:
        """Inject the active DNS engine adapter (e.g., `PiholeV6Adapter`)."""
        self._provider = provider

    async def get_health(self) -> DNSHealthResponse:
        """Check whether the DNS engine API is reachable and authenticated."""
        reachable = await self._provider.is_reachable()
        return DNSHealthResponse(
            status="connected" if reachable else "unreachable",
        )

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

    async def get_stats(self) -> DNSStatsResponse:
        """Retrieve detailed DNS statistics alongside current blocking state."""
        blocking, summary = await asyncio.gather(
            self._provider.get_blocking_status(),
            self._provider.get_summary_stats(),
        )

        return DNSStatsResponse(
            total_queries=summary.total_queries,
            blocked_queries=summary.blocked_queries,
            allowed_queries=summary.allowed_queries,
            forwarded_queries=summary.forwarded_queries,
            cached_queries=summary.cached_queries,
            percent_blocked=summary.percent_blocked,
            unique_domains=summary.unique_domains,
            domains_being_blocked=summary.domains_being_blocked,
            active_clients=summary.active_clients,
            blocking_enabled=blocking.enabled,
        )

    async def get_top_domains(self, count: int = 10) -> DNSTopDomainsResponse:
        """
        Fetch the most frequently queried permitted and blocked domains concurrently.

        Executes both read-only provider lookups in parallel via `asyncio.gather`
        so dashboard widgets receive both rankings in a single backend round-trip.
        """
        permitted_entries, blocked_entries = await asyncio.gather(
            self._provider.get_top_domains(blocked=False, count=count),
            self._provider.get_top_domains(blocked=True, count=count),
        )

        return DNSTopDomainsResponse(
            permitted=[
                DNSTopDomainItem(domain=entry.domain, count=entry.count)
                for entry in permitted_entries
            ],
            blocked=[
                DNSTopDomainItem(domain=entry.domain, count=entry.count)
                for entry in blocked_entries
            ],
            limit=count,
        )

    async def get_top_clients(self, count: int = 10) -> DNSTopClientsResponse:
        """
        Fetch top querying clients ranked by total and blocked queries concurrently.

        Executes both read-only provider lookups concurrently via `asyncio.gather`
        without writing to PostgreSQL or generating audit logs.
        """
        total_entries, blocked_entries = await asyncio.gather(
            self._provider.get_top_clients(blocked=False, count=count),
            self._provider.get_top_clients(blocked=True, count=count),
        )

        return DNSTopClientsResponse(
            total_clients=[
                DNSTopClientItem(ip=entry.ip, name=entry.name, count=entry.count)
                for entry in total_entries
            ],
            blocked_clients=[
                DNSTopClientItem(ip=entry.ip, name=entry.name, count=entry.count)
                for entry in blocked_entries
            ],
            limit=count,
        )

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
    ) -> DNSQueryListResponse:
        """
        Retrieve paginated recent DNS queries with optional filters and cursor metadata.
        """
        # Forward all validated filter and pagination options to the DNS provider.
        page = await self._provider.get_recent_queries(
            limit=limit,
            offset=offset,
            domain=domain,
            status=status,
            client_ip=client_ip,
            from_ts=from_ts,
            until_ts=until_ts,
            cursor=cursor,
        )
        return DNSQueryListResponse(
            queries=[
                DNSQueryEntryResponse(
                    query_id=item.query_id,
                    timestamp=item.timestamp,
                    domain=item.domain,
                    query_type=item.query_type,
                    status=item.status,
                    client_ip=item.client_ip,
                    client_name=item.client_name,
                    reply_type=item.reply_type,
                )
                for item in page.queries
            ],
            total_records=page.total_records,
            filtered_records=page.filtered_records,
            limit=limit,
            offset=offset,
            cursor=page.cursor,
            earliest_timestamp=page.earliest_timestamp,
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

    async def list_domain_rules(
        self, rule_type: Literal["allow", "deny"]
    ) -> DomainRuleListResponse:
        """Return all exact allow or deny rules registered in Pi-hole."""
        rules = await self._provider.list_domain_rules(rule_type=rule_type)
        return DomainRuleListResponse(
            rules=[
                DomainRuleResponse(
                    domain=r.domain,
                    rule_type=r.rule_type,
                    kind=r.kind,
                    comment=r.comment,
                    enabled=r.enabled,
                )
                for r in rules
            ]
        )

    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
    ) -> DomainRuleResponse:
        """Add an exact allow or deny domain rule via the DNS engine."""
        rule = await self._provider.add_domain_rule(
            domain=domain,
            rule_type=rule_type,
            comment=comment,
        )
        return DomainRuleResponse(
            domain=rule.domain,
            rule_type=rule.rule_type,
            kind=rule.kind,
            comment=rule.comment,
            enabled=rule.enabled,
        )

    async def update_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        enabled: Optional[bool] = None,
        comment: Any = _UNSET,
    ) -> DomainRuleResponse:
        """
        Update an exact allow or deny domain rule while preserving omitted fields.

        Passes `_UNSET` when `comment` was omitted so the Pi-hole adapter keeps
        any existing comment intact instead of clearing it.
        """
        rule = await self._provider.update_domain_rule(
            domain=domain,
            rule_type=rule_type,
            kind="exact",
            comment=comment,
            enabled=enabled,
        )
        return DomainRuleResponse(
            domain=rule.domain,
            rule_type=rule.rule_type,
            kind=rule.kind,
            comment=rule.comment,
            enabled=rule.enabled,
        )

    async def remove_domain_rule(
        self, domain: str, rule_type: Literal["allow", "deny"]
    ) -> bool:
        """Remove an exact allow or deny domain rule. Returns False if absent."""
        return await self._provider.remove_domain_rule(
            domain=domain, rule_type=rule_type
        )

    async def refresh_gravity(self) -> GravityRefreshResponse:
        """Trigger a Pi-hole Gravity update and return a clean confirmation."""
        summary_line = await self._provider.trigger_gravity_update()
        return GravityRefreshResponse(status="ok", message=summary_line)

    @staticmethod
    def _to_filter_list_response(entry: PiholeFilterList) -> FilterListResponse:
        """Convert normalized `PiholeFilterList` dataclass into API schema."""
        return FilterListResponse(
            id=entry.id,
            address=entry.address,
            type=entry.list_type,
            comment=entry.comment,
            groups=list(entry.groups),
            enabled=entry.enabled,
        )

    async def list_filter_lists(
        self, list_type: Optional[Literal["allow", "block"]] = None
    ) -> FilterListListResponse:
        """List Pi-hole blocklist and/or allowlist subscriptions."""
        entries = await self._provider.list_filter_lists(list_type=list_type)
        return FilterListListResponse(
            lists=[self._to_filter_list_response(entry) for entry in entries]
        )

    async def create_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Optional[str] = None,
        enabled: bool = True,
    ) -> FilterListResponse:
        """Create a Pi-hole blocklist or allowlist subscription."""
        created = await self._provider.create_filter_list(
            address=address,
            list_type=list_type,
            groups=groups,
            comment=comment,
            enabled=enabled,
        )
        return self._to_filter_list_response(created)

    @staticmethod
    def _find_matching_filter_list(
        entries: Sequence[PiholeFilterList],
        requested_address: str,
    ) -> Optional[PiholeFilterList]:
        """Match exact stored identifier first, falling back to host-normalized match."""
        for entry in entries:
            if entry.address == requested_address:
                return entry
        for entry in entries:
            if filter_list_addresses_match(entry.address, requested_address):
                return entry
        return None

    async def update_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
    ) -> FilterListResponse:
        """
        Update metadata on an existing filter list subscription while preserving
        the existing subscription address and omitted fields.
        """
        existing_entries = await self._provider.list_filter_lists(list_type=list_type)
        matched = self._find_matching_filter_list(existing_entries, address)
        if matched is None:
            try:
                validate_list_address(address)
            except ValueError as exc:
                raise ValueError(
                    "Only existing filter-list subscriptions may use non-HTTPS or restricted addresses."
                ) from exc
            raise PiholeNotFoundError(
                f"Pi-hole {list_type} list '{address}' was not found."
            )

        updated = await self._provider.update_filter_list(
            address=matched.address,
            list_type=list_type,
            groups=groups,
            comment=comment,
            enabled=enabled,
        )
        return self._to_filter_list_response(updated)

    async def delete_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
    ) -> bool:
        """
        Delete an existing Pi-hole filter list subscription after verifying it exists.

        Permits removal of legacy HTTP subscriptions already registered in Pi-hole
        while rejecting unsubscribed arbitrary non-HTTPS/restricted URLs before delete.
        """
        existing_entries = await self._provider.list_filter_lists(list_type=list_type)
        matched = self._find_matching_filter_list(existing_entries, address)
        if matched is None:
            try:
                validate_list_address(address)
            except ValueError as exc:
                raise ValueError(
                    "Only existing filter-list subscriptions may use non-HTTPS or restricted addresses."
                ) from exc
            return False

        return await self._provider.delete_filter_list(
            address=matched.address, list_type=list_type
        )
