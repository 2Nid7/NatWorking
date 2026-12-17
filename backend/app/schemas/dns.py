"""
Pydantic request and response schemas for the DNS Filtering Management endpoints.
"""

from datetime import datetime
import ipaddress
import re
from typing import List, Literal, Optional
from urllib.parse import SplitResult, urlsplit, urlunsplit
from pydantic import BaseModel, Field, StrictInt, field_validator, model_validator

from app.schemas.device_activity import AttributedDNSQuery

# Strict hostname/domain validation pattern (rejects whitespace, slashes, and control chars)
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def validate_domain_value(raw_domain: str) -> str:
    """Normalize and validate an exact DNS domain name."""
    cleaned = raw_domain.strip().lower().rstrip(".")
    if not _DOMAIN_PATTERN.match(cleaned):
        raise ValueError("Invalid domain name format.")
    return cleaned


# Maximum accepted filter-list subscription URL length.
MAX_FILTER_LIST_URL_LENGTH = 2048

# Exact local-only hostnames and suffixes blocked to prevent trivial internal targets.
_LOCAL_LIST_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    }
)
_LOCAL_LIST_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".lan",
    ".home",
    ".home.arpa",
    ".intranet",
    ".corp",
    ".arpa",
)
_HOST_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_TLD_PATTERN = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


def _is_unsafe_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """
    Return True for any non-public IPv4 or IPv6 address (loopback, private,
    link-local, CGNAT, multicast, reserved, unspecified, or IPv4-mapped unsafe).
    """
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True

    if isinstance(ip_obj, ipaddress.IPv6Address):
        # Unwrap IPv4-mapped/compatible transition formats (`::ffff:127.0.0.1`, etc.)
        # so embedded private or loopback IPv4 addresses cannot bypass IPv6 checks.
        for embedded in (ip_obj.ipv4_mapped, ip_obj.sixtofour):
            if embedded is not None and _is_unsafe_ip(embedded):
                return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_unsafe_ip(server_ip) or _is_unsafe_ip(client_ip):
                return True

    return False


def _validate_basic_http_url_parts(address: str) -> tuple[str, SplitResult]:
    """
    Validate common URL safety invariants shared by new and legacy filter-list URLs
    and return `(cleaned_address, urlsplit_result)` without altering casing.
    """
    if not isinstance(address, str):
        raise ValueError("Filter list address must be a string.")

    cleaned = address.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(
            "Filter list address cannot be empty or contain whitespace or control characters."
        )
    if len(cleaned) > MAX_FILTER_LIST_URL_LENGTH:
        raise ValueError(
            f"Filter list URL cannot exceed {MAX_FILTER_LIST_URL_LENGTH} characters."
        )

    parsed = urlsplit(cleaned)
    if not parsed.netloc:
        raise ValueError("Filter list URL must include a valid host.")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError("Filter list URL cannot contain embedded credentials.")

    # Reject dangling empty ports such as `https://example.org:/list.txt`.
    host_port_part = parsed.netloc
    if host_port_part.startswith("["):
        closing = host_port_part.find("]")
        if closing == -1:
            raise ValueError("Invalid IPv6 host syntax in filter list URL.")
        after_bracket = host_port_part[closing + 1 :]
        if after_bracket == ":" or (after_bracket and not after_bracket.startswith(":")):
            raise ValueError("Invalid port in filter list URL.")
    elif host_port_part.endswith(":"):
        raise ValueError("Invalid port in filter list URL.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in filter list URL.") from exc
    if port is not None and (port < 1 or port > 65535):
        raise ValueError("Filter list URL port must be between 1 and 65535.")

    raw_hostname = (parsed.hostname or "").lower()
    if not raw_hostname or "%" in raw_hostname:
        raise ValueError("Filter list URL must include a valid hostname.")

    return cleaned, parsed


def validate_existing_list_address(address: str) -> str:
    """
    Validate syntax of an existing subscription identifier for UPDATE/DELETE lookups.

    Permits legacy `http://` schemes alongside `https://` and intentionally keeps
    the trimmed identifier verbatim without rewriting host, path, query, or fragment.
    """
    cleaned, parsed = _validate_basic_http_url_parts(address)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            "Filter list URL must use the http:// or https:// scheme."
        )
    return cleaned


def filter_list_addresses_match(
    existing_address: str, requested_address: str
) -> bool:
    """
    Compare a stored Pi-hole subscription address against a requested lookup address.

    Matches exact strings first, and otherwise allows case-insensitive scheme/hostname
    (and canonical IP literal) comparison while requiring path, query string, and
    fragment to match strictly verbatim.
    """
    if existing_address == requested_address:
        return True

    existing_parts = urlsplit(existing_address.strip())
    requested_parts = urlsplit(requested_address.strip())

    if existing_parts.scheme.lower() != requested_parts.scheme.lower():
        return False
    if (
        existing_parts.path != requested_parts.path
        or existing_parts.query != requested_parts.query
        or existing_parts.fragment != requested_parts.fragment
    ):
        return False

    try:
        if existing_parts.port != requested_parts.port:
            return False
    except ValueError:
        return False

    def _canonical_host(raw_host: Optional[str]) -> str:
        host = (raw_host or "").lower().rstrip(".")
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return host

    return _canonical_host(existing_parts.hostname) == _canonical_host(
        requested_parts.hostname
    )


def validate_list_address(address: str) -> str:
    """
    Validate and safely normalize a new public HTTPS filter-list subscription URL.

    Enforces HTTPS-only, bounded length, no embedded credentials, strict port and
    hostname/IP validation (blocking private/loopback/link-local/multicast/reserved/
    unspecified IPv4 & IPv6 literals as well as localhost/local-only suffixes), and
    normalizes scheme/hostname casing without altering case-sensitive paths, queries,
    or fragments.
    """
    cleaned, parsed = _validate_basic_http_url_parts(address)
    if parsed.scheme.lower() != "https":
        raise ValueError("Filter list URL must use the https:// scheme.")

    normalized_host = (parsed.hostname or "").lower().rstrip(".")
    if not normalized_host:
        raise ValueError("Filter list URL must include a valid public hostname.")

    port = parsed.port

    try:
        ip_obj = ipaddress.ip_address(normalized_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_unsafe_ip(ip_obj):
            raise ValueError(
                "Filter list URL cannot target private, loopback, link-local, "
                "multicast, reserved, or unspecified IP addresses."
            )
        canonical_host = (
            f"[{ip_obj.compressed}]" if ip_obj.version == 6 else str(ip_obj)
        )
    else:
        if (
            normalized_host in _LOCAL_LIST_HOSTNAMES
            or normalized_host.endswith(_LOCAL_LIST_HOST_SUFFIXES)
        ):
            raise ValueError(
                "Filter list URL cannot target localhost or local-only hostnames."
            )
        if len(normalized_host) > 253:
            raise ValueError("Filter list URL hostname is too long.")

        labels = normalized_host.split(".")
        if (
            len(labels) < 2
            or any(not _HOST_LABEL_PATTERN.match(label) for label in labels)
            or not _HOST_TLD_PATTERN.match(labels[-1])
        ):
            raise ValueError("Filter list URL must use a valid public hostname.")
        canonical_host = normalized_host

    normalized_netloc = f"{canonical_host}:{port}" if port is not None else canonical_host
    return urlunsplit(
        ("https", normalized_netloc, parsed.path, parsed.query, parsed.fragment)
    )


def _normalize_group_ids_input(raw_groups: Optional[List[int]]) -> Optional[List[int]]:
    """Deduplicate non-negative integer group IDs while preserving explicit `[]`."""
    if raw_groups is None:
        return None
    seen: dict[int, None] = {}
    for gid in raw_groups:
        if isinstance(gid, bool) or not isinstance(gid, int) or gid < 0:
            raise ValueError("Group IDs must be integers >= 0.")
        seen.setdefault(gid, None)
    return list(seen.keys())


class DNSHealthResponse(BaseModel):
    """Health status of the underlying Pi-hole DNS engine integration."""

    status: Literal["connected", "unreachable"]
    engine: Literal["pihole_v6"] = "pihole_v6"


class DNSStatusResponse(BaseModel):
    """Combined DNS blocking state and live summary statistics from Pi-hole."""

    enabled: bool = Field(..., description="True when DNS filtering is active.")
    status: Literal["enabled", "disabled"] = Field(
        ..., description="Human-readable blocking state."
    )
    timer_seconds: Optional[int] = Field(
        default=None,
        description="Remaining seconds before automatic resume if temporarily paused.",
    )
    total_queries: int = Field(..., description="Total DNS queries handled.")
    blocked_queries: int = Field(..., description="Total DNS queries blocked.")
    percent_blocked: float = Field(..., description="Percentage of queries blocked.")
    domains_being_blocked: int = Field(
        ..., description="Total domains compiled in Pi-hole Gravity."
    )
    active_clients: int = Field(..., description="Active LAN clients observed.")


class DNSStatsResponse(BaseModel):
    """Detailed real-time DNS statistics retrieved from Pi-hole."""

    total_queries: int
    blocked_queries: int
    allowed_queries: int
    forwarded_queries: int
    cached_queries: int
    percent_blocked: float
    unique_domains: int
    domains_being_blocked: int
    active_clients: int
    blocking_enabled: bool


class DNSTopDomainItem(BaseModel):
    """Single top permitted or blocked domain entry returned by Pi-hole."""

    domain: str
    count: int = Field(..., ge=0)


class DNSTopDomainsResponse(BaseModel):
    """Combined top permitted and blocked domain rankings."""

    permitted: List[DNSTopDomainItem]
    blocked: List[DNSTopDomainItem]
    limit: int = Field(..., ge=1, le=100)


class DNSTopClientItem(BaseModel):
    """Single top querying client entry returned by Pi-hole."""

    ip: str
    name: Optional[str] = None
    count: int = Field(..., ge=0)


class DNSTopClientsResponse(BaseModel):
    """Combined top clients ranked by total and blocked DNS queries."""

    total_clients: List[DNSTopClientItem]
    blocked_clients: List[DNSTopClientItem]
    limit: int = Field(..., ge=1, le=100)


class DNSToggleRequest(BaseModel):
    """Payload to enable, disable, or temporarily pause DNS filtering."""

    enabled: bool = Field(..., description="Target filtering state (`true` or `false`).")
    duration_seconds: Optional[int] = Field(
        default=None,
        ge=10,
        le=86400,
        description="Optional auto-restore timer in seconds (10s to 24h) when pausing.",
    )


class DNSDisableRequest(BaseModel):
    """Optional payload for `POST /api/v1/dns/disable` supporting timed pause."""

    duration_seconds: Optional[int] = Field(
        default=None,
        ge=10,
        le=86400,
        description="Optional duration in seconds before Pi-hole auto-enables blocking.",
    )


class DNSQueryEntryResponse(BaseModel):
    """Single recent DNS query entry returned from Pi-hole."""

    query_id: Optional[int] = None
    timestamp: Optional[datetime] = None
    domain: str
    query_type: str
    status: str
    client_ip: Optional[str] = None
    client_name: Optional[str] = None
    reply_type: Optional[str] = None


class DNSQueryListResponse(BaseModel):
    """Paginated response wrapper for `GET /api/v1/dns/queries`."""

    queries: List[DNSQueryEntryResponse]
    total_records: int
    filtered_records: int
    limit: int
    offset: int
    cursor: Optional[int] = None
    earliest_timestamp: Optional[datetime] = None


class DNSAttributedQueryListResponse(BaseModel):
    """
    Paginated DNS query response enriched with device attribution (`include_attribution=true`).
    """

    queries: List[AttributedDNSQuery]
    total_records: int
    filtered_records: int
    limit: int
    offset: int
    cursor: Optional[int] = None
    earliest_timestamp: Optional[datetime] = None


class DomainRuleRequest(BaseModel):
    """Payload to add an exact allow or block rule for a domain."""

    domain: str = Field(..., min_length=3, max_length=253)
    comment: Optional[str] = Field(default=None, max_length=200)

    @field_validator("domain")
    @classmethod
    def check_domain(cls, value: str) -> str:
        """Ensure submitted domain is well-formed and lowercase."""
        return validate_domain_value(value)


class DomainRuleUpdateRequest(BaseModel):
    """
    Partial update payload for an existing exact allow or deny domain rule.

    Uses Pydantic's `model_fields_set` so callers can omit either `enabled` or
    `comment` without overwriting existing values, while still allowing an
    explicit `comment: null` (or blank string) to clear an existing comment.
    """

    enabled: Optional[bool] = None
    comment: Optional[str] = Field(default=None, max_length=200)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: Optional[str]) -> Optional[str]:
        """Trim surrounding whitespace and normalize blank comments to `None`."""
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> "DomainRuleUpdateRequest":
        """Reject empty updates and explicit `enabled: null` values."""
        if not self.model_fields_set:
            raise ValueError(
                "At least one field ('enabled' or 'comment') must be provided."
            )
        if "enabled" in self.model_fields_set and self.enabled is None:
            raise ValueError("'enabled' cannot be null when provided.")
        return self


class DomainRuleResponse(BaseModel):
    """Representation of an exact allow or deny rule in Pi-hole."""

    domain: str
    rule_type: Literal["allow", "deny"]
    kind: Literal["exact", "regex"]
    comment: Optional[str] = None
    enabled: bool


class DomainRuleListResponse(BaseModel):
    """List wrapper for exact allow or deny rules."""

    rules: List[DomainRuleResponse]


class FilterListRequest(BaseModel):
    """Payload to subscribe Pi-hole to an external blocklist or allowlist URL."""

    address: str
    type: Literal["allow", "block"] = "block"
    comment: Optional[str] = Field(default=None, max_length=200)
    groups: Optional[List[StrictInt]] = None
    enabled: bool = True

    @field_validator("address")
    @classmethod
    def check_address(cls, value: str) -> str:
        """Ensure new subscription URL satisfies strict public HTTPS rules."""
        return validate_list_address(value)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: Optional[str]) -> Optional[str]:
        """Trim surrounding whitespace and normalize blank comments to `None`."""
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None

    @field_validator("groups")
    @classmethod
    def check_groups(cls, value: Optional[List[int]]) -> Optional[List[int]]:
        """Ensure supplied group IDs are integers >= 0 while keeping `[]` distinct."""
        return _normalize_group_ids_input(value)


class FilterListUpdateRequest(BaseModel):
    """
    Partial update payload for an existing Pi-hole filter list subscription.

    Identifies the target subscription by `(address, type)` and uses
    `model_fields_set` so omitted `comment`, `groups`, or `enabled` fields
    preserve their existing Pi-hole values.
    """

    address: str
    type: Literal["allow", "block"] = "block"
    comment: Optional[str] = Field(default=None, max_length=200)
    groups: Optional[List[StrictInt]] = None
    enabled: Optional[bool] = None

    @field_validator("address")
    @classmethod
    def check_address(cls, value: str) -> str:
        """Preserve existing subscription lookup identifier while validating URL syntax."""
        return validate_existing_list_address(value)

    @field_validator("comment")
    @classmethod
    def normalize_comment(cls, value: Optional[str]) -> Optional[str]:
        """Trim surrounding whitespace and normalize blank comments to `None`."""
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None

    @field_validator("groups")
    @classmethod
    def check_groups(cls, value: Optional[List[int]]) -> Optional[List[int]]:
        """Ensure supplied group IDs are integers >= 0."""
        return _normalize_group_ids_input(value)

    @model_validator(mode="after")
    def require_at_least_one_update_field(self) -> "FilterListUpdateRequest":
        """Reject requests without any updatable attribute or with null enabled/groups."""
        updatable_fields = self.model_fields_set & {"comment", "groups", "enabled"}
        if not updatable_fields:
            raise ValueError(
                "At least one field ('comment', 'groups', or 'enabled') must be provided."
            )
        if "enabled" in self.model_fields_set and self.enabled is None:
            raise ValueError("'enabled' cannot be null when provided.")
        if "groups" in self.model_fields_set and self.groups is None:
            raise ValueError("'groups' cannot be null when provided.")
        return self


class FilterListDeleteRequest(BaseModel):
    """Payload identifying a Pi-hole filter list subscription to unsubscribe/remove."""

    address: str
    type: Literal["allow", "block"] = "block"

    @field_validator("address")
    @classmethod
    def check_address(cls, value: str) -> str:
        """Preserve existing subscription lookup identifier while validating URL syntax."""
        return validate_existing_list_address(value)


class FilterListResponse(BaseModel):
    """Representation of a Pi-hole blocklist or allowlist subscription."""

    id: Optional[int] = None
    address: str
    type: Literal["allow", "block"]
    comment: Optional[str] = None
    groups: List[int] = Field(default_factory=list)
    enabled: bool


class FilterListListResponse(BaseModel):
    """List wrapper for Pi-hole blocklist and allowlist subscriptions."""

    lists: List[FilterListResponse]


class GravityRefreshResponse(BaseModel):
    """Response returned after triggering a Pi-hole Gravity blocklist update."""

    status: Literal["ok"] = Field(..., description="Completion indicator.")
    message: str = Field(..., description="Summary message from Pi-hole Gravity.")
