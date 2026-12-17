"""
Pi-hole v6 REST API Adapter (`PiholeV6Adapter`).

Uses `httpx.AsyncClient` to communicate with Pi-hole v6's native `/api/*`
endpoints, handling session authentication (`X-FTL-SID` + `X-FTL-CSRF`),
automatic `401` session refresh, clean session termination (`DELETE /api/auth`),
timeouts, and strict credential redaction in all logs/errors.
"""

import asyncio
from datetime import datetime, timezone
import logging
import math
import re
from typing import Any, Dict, List, Literal, Optional, Sequence, Union
from urllib.parse import quote, urlparse
import httpx

from app.core.config import settings
from app.core.network_validators import (
    normalize_and_validate_hostname,
    normalize_and_validate_ip,
    normalize_and_validate_mac,
)
from app.integrations.pihole.base import (
    _UNSET,
    DNSBlockingState,
    DNSDomainRule,
    DNSProvider,
    DNSQueryPage,
    DNSQueryRecord,
    DNSSummaryStats,
    DNSTopClientEntry,
    DNSTopDomainEntry,
    PiholeClient,
    PiholeFilterList,
    PiholeGroup,
)
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeError,
    PiholeNotFoundError,
)
from app.schemas.dns import (
    validate_domain_value,
    validate_existing_list_address,
    validate_list_address,
)

logger = logging.getLogger(__name__)


def _to_utc_unix_timestamp(value: datetime, field_name: str) -> Union[int, float]:
    """
    Validate a timezone-aware datetime, normalize to UTC, and convert to Unix epoch seconds.

    Rejects naive datetimes explicitly so local system timezones are never
    silently assumed to be UTC.
    """
    # Ensure caller passed a genuine datetime instance before inspecting tzinfo.
    if not isinstance(value, datetime):
        raise ValueError(f"{field_name} must be a datetime instance.")

    # Naive datetimes have either tzinfo=None or utcoffset()=None; reject them safely.
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(
            f"{field_name} must be timezone-aware (UTC or explicit offset); "
            "naive datetimes are not allowed."
        )

    # Convert any fixed or named offset (for example +05:30) cleanly into UTC.
    utc_value = value.astimezone(timezone.utc)
    # Compute seconds since 1970-01-01T00:00:00Z.
    epoch_seconds = utc_value.timestamp()
    # Return an integer when exact to the second; otherwise keep sub-second precision.
    if utc_value.microsecond == 0:
        return int(epoch_seconds)
    return epoch_seconds


def _parse_utc_timestamp(raw_value: Any) -> Optional[datetime]:
    """
    Parse a Pi-hole Unix epoch timestamp safely into a UTC-aware datetime.

    Returns None when the field is absent, boolean, non-finite, or malformed.
    """
    # Booleans subclass int in Python, so exclude them before numeric conversion.
    if raw_value is None or isinstance(raw_value, bool):
        return None

    # Convert numeric or numeric-string epoch values into a floating-point count.
    try:
        numeric_value = float(raw_value)
    except (TypeError, ValueError):
        return None

    # Reject NaN and infinite values that would raise errors during datetime creation.
    if not math.isfinite(numeric_value):
        return None

    # Convert Unix epoch seconds to an explicit UTC datetime, guarding OS bounds.
    try:
        return datetime.fromtimestamp(numeric_value, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _parse_optional_int(raw_value: Any) -> Optional[int]:
    """
    Parse an optional integer metadata value (such as query ID or cursor) safely.

    Returns None when absent or malformed instead of failing the whole query page.
    """
    # Ignore absent values and booleans (since True/False act like 1/0 as ints).
    if raw_value is None or isinstance(raw_value, bool):
        return None

    # Return plain integers immediately without extra conversion overhead.
    if isinstance(raw_value, int):
        return raw_value

    # Accept exact whole-number floats such as 69.0 without truncating fractions.
    if isinstance(raw_value, float):
        if math.isfinite(raw_value) and raw_value.is_integer():
            return int(raw_value)
        return None

    # Parse clean numeric strings (for example "69") safely.
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None
        try:
            return int(stripped)
        except ValueError:
            return None

    return None


def _parse_non_negative_int(raw_value: Any, default: int) -> int:
    """
    Parse a non-negative integer count with a fallback default when missing or invalid.
    """
    # Reuse safe integer parsing so booleans and malformed strings never raise.
    parsed = _parse_optional_int(raw_value)
    # Fall back to the provided default when metadata is missing or negative.
    if parsed is None or parsed < 0:
        return default
    return parsed


# Safe group-name pattern (allows letters, digits, spaces, '.', '_', '-'; rejects slashes/control chars).
_GROUP_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
# Standard Linux network interface pattern (max 15 chars, e.g., eth0, wlan0, br-lan).
_INTERFACE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$")


def _encode_path_segment(value: str) -> str:
    """Percent-encode a validated identifier safely for Pi-hole REST URL paths."""
    return quote(value, safe="")


def _validate_group_name(name: str) -> str:
    """Validate and trim a non-empty Pi-hole group name safe for URL paths."""
    if not isinstance(name, str):
        raise ValueError("Group name must be a string.")
    cleaned = name.strip()
    if not cleaned or ".." in cleaned or not _GROUP_NAME_PATTERN.match(cleaned):
        raise ValueError(
            "Invalid Pi-hole group name. Use 1-64 safe characters without slashes or '..'."
        )
    return cleaned


def _validate_group_ids(
    group_ids: Optional[Sequence[int]],
    default: Optional[List[int]] = None,
) -> List[int]:
    """
    Validate group IDs (`>= 0`, allowing built-in group ID 0) without altering explicit `[]`.

    - When `group_ids is None`, returns `list(default)` (or `[]`).
    - When `group_ids == []`, preserves `[]` explicitly (never substitutes `[0]`).
    """
    if group_ids is None:
        return list(default) if default is not None else []

    if isinstance(group_ids, (str, bytes)):
        raise ValueError("group_ids must be a sequence of integer group IDs.")

    seen: Dict[int, None] = {}
    for raw_gid in group_ids:
        # Exclude booleans explicitly because bool inherits from int in Python.
        if isinstance(raw_gid, bool) or not isinstance(raw_gid, int) or raw_gid < 0:
            raise ValueError(
                f"Invalid Pi-hole group ID: {raw_gid!r}. Expected integer >= 0."
            )
        seen.setdefault(raw_gid, None)
    return list(seen.keys())


def _validate_client_identifier(client: str) -> str:
    """
    Validate a Pi-hole client identifier across IPv4, IPv6, MAC, hostname, or interface formats.
    """
    if not isinstance(client, str):
        raise ValueError("Client identifier must be a string.")
    cleaned = client.strip()
    if not cleaned:
        raise ValueError("Client identifier cannot be empty.")
    # Reject path-unsafe, '..', whitespace, or control characters before format matching.
    if (
        ".." in cleaned
        or any(ch in cleaned for ch in ("/", "\\", "?", "#", "%"))
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
    ):
        raise ValueError(f"Invalid characters in client identifier: {client!r}")

    # 1. Try IPv4/IPv6 first so canonical compressed IPv6 normalization applies.
    try:
        normalized_ip, _ = normalize_and_validate_ip(cleaned)
        return normalized_ip
    except ValueError:
        pass

    # 2. Try standard MAC formats (`aa:bb:cc:dd:ee:ff`, `aa-bb-...`).
    if ":" in cleaned or "-" in cleaned:
        try:
            normalized_mac = normalize_and_validate_mac(cleaned)
            if normalized_mac is not None:
                return normalized_mac
        except ValueError:
            pass

    # 3. Accept valid LAN hostnames or Linux interface names (`eth0`, `br-lan`).
    if _INTERFACE_PATTERN.match(cleaned):
        return cleaned
    try:
        validated_host = normalize_and_validate_hostname(cleaned)
        if validated_host is not None:
            return validated_host
    except ValueError:
        pass

    raise ValueError(
        f"Invalid Pi-hole client identifier {client!r}. Expected IPv4, IPv6, MAC, hostname, or interface."
    )


def _validate_list_type(list_type: str) -> Literal["allow", "block"]:
    """Ensure filter list polarity is strictly `'allow'` or `'block'`."""
    if list_type not in ("allow", "block"):
        raise ValueError(f"Invalid list type {list_type!r}. Expected 'allow' or 'block'.")
    return list_type  # type: ignore[return-value]


def _validate_domain_type(rule_type: str) -> Literal["allow", "deny"]:
    """Ensure domain rule polarity is strictly `'allow'` or `'deny'`."""
    if rule_type not in ("allow", "deny"):
        raise ValueError(f"Invalid domain rule type {rule_type!r}. Expected 'allow' or 'deny'.")
    return rule_type  # type: ignore[return-value]


def _validate_domain_kind(kind: str) -> Literal["exact", "regex"]:
    """Ensure domain rule kind is strictly `'exact'` or `'regex'`."""
    if kind not in ("exact", "regex"):
        raise ValueError(f"Invalid domain rule kind {kind!r}. Expected 'exact' or 'regex'.")
    return kind  # type: ignore[return-value]


def _validate_domain_for_kind(domain: str, kind: Literal["exact", "regex"]) -> str:
    """Validate an exact domain via `validate_domain_value` or compile-check regex rules."""
    if not isinstance(domain, str):
        raise ValueError("Domain rule pattern must be a string.")
    if kind == "exact":
        return validate_domain_value(domain)

    cleaned = domain.strip()
    if not cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("Regex domain pattern cannot be empty or contain control characters.")
    try:
        re.compile(cleaned)
    except re.error as exc:
        raise ValueError(f"Invalid domain regex pattern: {exc}") from exc
    return cleaned


def _validate_list_address(address: str) -> str:
    """Validate a new public HTTPS filter list subscription URL safely."""
    return validate_list_address(address)


def _validate_existing_list_address(address: str) -> str:
    """Validate lookup syntax for an existing filter list without rewriting it."""
    return validate_existing_list_address(address)


def _parse_group_ids(raw_groups: Any) -> List[int]:
    """Parse Pi-hole's integer group ID list safely while preserving empty lists."""
    if not isinstance(raw_groups, list):
        return []
    parsed_ids: List[int] = []
    for item in raw_groups:
        gid = _parse_optional_int(item)
        if gid is not None and gid >= 0:
            parsed_ids.append(gid)
    return parsed_ids


def _parse_json_dict(response: httpx.Response, context: str) -> Dict[str, Any]:
    """Decode an HTTP response into a JSON object, raising `PiholeError` on malformed payloads."""
    try:
        data = response.json()
    except ValueError as exc:
        raise PiholeError(f"Pi-hole {context} returned invalid JSON.") from exc
    if not isinstance(data, dict):
        raise PiholeError(f"Pi-hole {context} returned an unexpected response structure.")
    return data


def _check_processed_errors(data: Dict[str, Any], context: str) -> None:
    """Raise `PiholeError` if Pi-hole's `processed.errors` array reports a failed mutation."""
    processed = data.get("processed")
    if not isinstance(processed, dict):
        return
    errors = processed.get("errors")
    if isinstance(errors, list) and errors:
        first_err = errors[0]
        err_msg = (
            str(first_err.get("error", "Unknown error"))
            if isinstance(first_err, dict)
            else str(first_err)
        )
        raise PiholeError(f"Pi-hole {context} failed: {err_msg}")


class PiholeV6Adapter(DNSProvider):
    """Async adapter wrapping Pi-hole v6's supported REST API."""

    def __init__(
        self,
        base_url: str,
        api_password: str,
        timeout_seconds: float = 10.0,
    ) -> None:
        """
        Initialize the Pi-hole adapter.

        Args:
            base_url: Base URL of the Pi-hole web/API server (e.g. `http://127.0.0.1:8080`).
            api_password: Password loaded from `.env` (`PIHOLE_API_PASSWORD`).
            timeout_seconds: Network timeout applied to every Pi-hole API call.
        """
        # Strip trailing slash so endpoint concatenation stays consistent
        self._base_url = base_url.rstrip("/")
        self._api_password = api_password
        # Reuse a single AsyncClient connection pool for performance
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=timeout_seconds,
        )
        # Cached session identifiers returned by POST /api/auth (never logged)
        self._sid: Optional[str] = None
        self._csrf: Optional[str] = None
        # Lock ensures concurrent FastAPI requests don't race while authenticating
        self._auth_lock = asyncio.Lock()

    async def _authenticate(self, force_refresh: bool = False) -> Dict[str, str]:
        """
        Authenticate with Pi-hole `/api/auth` and return session headers.

        Caches `X-FTL-SID` and `X-FTL-CSRF` in memory until invalidated or expired.
        Never logs passwords or session tokens.
        """
        async with self._auth_lock:
            # Return cached headers immediately if present and refresh not forced
            if self._sid and self._csrf and not force_refresh:
                return {"X-FTL-SID": self._sid, "X-FTL-CSRF": self._csrf}

            try:
                response = await self._client.post(
                    "/api/auth",
                    json={"password": self._api_password},
                )
            except httpx.HTTPError as exc:
                logger.warning("Pi-hole auth connection failed (%s).", type(exc).__name__)
                raise PiholeConnectionError(
                    f"Could not connect to Pi-hole at {self._base_url}."
                ) from exc

            if response.status_code == 401:
                self._sid = None
                self._csrf = None
                logger.warning("Pi-hole rejected configured API credentials (HTTP 401).")
                raise PiholeAuthError("Pi-hole rejected the configured API password.")

            if response.status_code >= 400:
                raise PiholeError(
                    f"Unexpected Pi-hole auth error (HTTP {response.status_code})."
                )

            payload = response.json()
            session = payload.get("session", {})
            if not session.get("valid") or not session.get("sid"):
                self._sid = None
                self._csrf = None
                raise PiholeAuthError("Pi-hole returned an invalid session response.")

            # Store session credentials in memory only
            self._sid = str(session["sid"])
            self._csrf = str(session.get("csrf", ""))
            return {"X-FTL-SID": self._sid, "X-FTL-CSRF": self._csrf}

    async def _request(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        timeout_override: Optional[float] = None,
        allow_404: bool = False,
    ) -> httpx.Response:
        """
        Send an authenticated HTTP request to Pi-hole, retrying once on `401`.
        """
        headers = await self._authenticate()

        try:
            response = await self._client.request(
                method=method,
                url=path,
                headers=headers,
                json=json_body,
                params=params,
                timeout=timeout_override,
            )
            # If the cached SID expired, re-authenticate once and retry the call
            if response.status_code == 401:
                headers = await self._authenticate(force_refresh=True)
                response = await self._client.request(
                    method=method,
                    url=path,
                    headers=headers,
                    json=json_body,
                    params=params,
                    timeout=timeout_override,
                )
        except httpx.HTTPError as exc:
            logger.warning(
                "Pi-hole API %s %s failed (%s).", method, path, type(exc).__name__
            )
            raise PiholeConnectionError(
                f"Communication error calling Pi-hole {method} {path}."
            ) from exc

        if response.status_code == 401:
            raise PiholeAuthError("Pi-hole session unauthorized after refresh.")
        if response.status_code == 404 and allow_404:
            return response
        if response.status_code >= 400:
            raise PiholeError(
                f"Pi-hole API error on {method} {path}: HTTP {response.status_code}"
            )

        return response

    async def is_reachable(self) -> bool:
        """Return True if Pi-hole responds and authenticates cleanly, else False."""
        try:
            await self._request("GET", "/api/dns/blocking")
            return True
        except PiholeError:
            return False

    async def get_blocking_status(self) -> DNSBlockingState:
        """Query `GET /api/dns/blocking` and map to `DNSBlockingState`."""
        response = await self._request("GET", "/api/dns/blocking")
        data = response.json()
        raw_timer = data.get("timer")
        return DNSBlockingState(
            enabled=(data.get("blocking") == "enabled"),
            timer_seconds=int(raw_timer) if raw_timer is not None else None,
        )

    async def set_blocking(
        self, enabled: bool, timer_seconds: Optional[int] = None
    ) -> DNSBlockingState:
        """Call `POST /api/dns/blocking` to enable, disable, or pause filtering."""
        payload: Dict[str, Any] = {"blocking": enabled}
        # Only pass timer when pausing/disabling for a bounded duration
        if timer_seconds is not None:
            payload["timer"] = timer_seconds

        response = await self._request("POST", "/api/dns/blocking", json_body=payload)
        data = response.json()
        raw_timer = data.get("timer")
        return DNSBlockingState(
            enabled=(data.get("blocking") == "enabled"),
            timer_seconds=int(raw_timer) if raw_timer is not None else None,
        )

    async def get_summary_stats(self) -> DNSSummaryStats:
        """Query `GET /api/stats/summary` and map real Pi-hole statistics cleanly."""
        response = await self._request("GET", "/api/stats/summary")
        data = response.json()
        queries = data.get("queries", {}) or {}
        clients = data.get("clients", {}) or {}
        gravity = data.get("gravity", {}) or {}

        total = int(queries.get("total", 0))
        blocked = int(queries.get("blocked", 0))
        forwarded = int(queries.get("forwarded", 0))
        cached = int(queries.get("cached", 0))
        # Allowed queries represent queries not blocked (forwarded + cached)
        allowed = max(0, total - blocked)

        return DNSSummaryStats(
            total_queries=total,
            blocked_queries=blocked,
            allowed_queries=allowed,
            forwarded_queries=forwarded,
            cached_queries=cached,
            percent_blocked=round(float(queries.get("percent_blocked", 0.0)), 2),
            unique_domains=int(queries.get("unique_domains", 0)),
            domains_being_blocked=int(gravity.get("domains_being_blocked", 0)),
            active_clients=int(clients.get("active", 0)),
        )

    async def get_top_domains(
        self,
        blocked: bool = False,
        count: int = 10,
    ) -> List[DNSTopDomainEntry]:
        """
        Query `GET /api/stats/top_domains` for top permitted or blocked domains.

        Validates `count` (1..100, rejecting booleans explicitly) before sending
        the authenticated request, skips malformed individual entries safely, and
        raises `PiholeError` if Pi-hole returns malformed JSON or a non-list
        `domains` field.
        """
        # Booleans subclass int in Python, so reject bool explicitly before range checks
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 1
            or count > 100
        ):
            raise ValueError("count must be an integer between 1 and 100.")

        response = await self._request(
            "GET",
            "/api/stats/top_domains",
            params={"blocked": bool(blocked), "count": count},
        )
        data = _parse_json_dict(response, "GET /api/stats/top_domains")

        # Missing `domains` key is treated as an empty ranking; present non-list raises PiholeError
        if "domains" not in data:
            return []
        raw_domains = data["domains"]
        if not isinstance(raw_domains, list):
            raise PiholeError(
                "Pi-hole GET /api/stats/top_domains returned a non-list 'domains' field."
            )

        entries: List[DNSTopDomainEntry] = []
        for item in raw_domains:
            if not isinstance(item, dict):
                continue

            raw_domain = item.get("domain")
            if not isinstance(raw_domain, str) or not raw_domain.strip():
                continue

            # Parse non-negative integer count while ignoring booleans and malformed values
            parsed_count = _parse_optional_int(item.get("count"))
            if parsed_count is None or parsed_count < 0:
                continue

            entries.append(
                DNSTopDomainEntry(domain=raw_domain.strip(), count=parsed_count)
            )

        return entries

    async def get_top_clients(
        self,
        blocked: bool = False,
        count: int = 10,
    ) -> List[DNSTopClientEntry]:
        """
        Query `GET /api/stats/top_clients` for top querying clients.

        Validates `count` (integer 1..100, rejecting booleans explicitly) before
        calling `_request`, validates client IPs with Python's `ipaddress` module
        (via `normalize_and_validate_ip`), skips malformed entries safely, and
        raises `PiholeError` on malformed JSON or a non-list `clients` field.
        """
        # Booleans subclass int in Python, so reject bool explicitly before bounds checking
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 1
            or count > 100
        ):
            raise ValueError("count must be an integer between 1 and 100.")

        response = await self._request(
            "GET",
            "/api/stats/top_clients",
            params={"blocked": bool(blocked), "count": count},
        )
        data = _parse_json_dict(response, "GET /api/stats/top_clients")

        # Missing `clients` field is treated as empty; present non-list raises PiholeError
        if "clients" not in data:
            return []
        raw_clients = data["clients"]
        if not isinstance(raw_clients, list):
            raise PiholeError(
                "Pi-hole GET /api/stats/top_clients returned a non-list 'clients' field."
            )

        entries: List[DNSTopClientEntry] = []
        for item in raw_clients:
            if not isinstance(item, dict):
                continue

            raw_ip = item.get("ip")
            if not isinstance(raw_ip, str):
                continue
            try:
                # Uses ipaddress.ip_address internally to normalize IPv4/IPv6 and reject invalid IPs
                normalized_ip, _ = normalize_and_validate_ip(raw_ip)
            except ValueError:
                continue

            # Parse non-negative integer count while ignoring booleans and malformed values
            parsed_count = _parse_optional_int(item.get("count"))
            if parsed_count is None or parsed_count < 0:
                continue

            raw_name = item.get("name")
            cleaned_name = (
                raw_name.strip() or None if isinstance(raw_name, str) else None
            )

            entries.append(
                DNSTopClientEntry(
                    ip=normalized_ip,
                    name=cleaned_name,
                    count=parsed_count,
                )
            )

        return entries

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
        Query `GET /api/queries` with server-side filters and pagination metadata.

        Converts timezone-aware `from_ts`/`until_ts` arguments to UTC Unix
        timestamps and rejects naive datetimes before sending HTTP requests.
        """
        # Convert optional datetime bounds to UTC Unix timestamps before querying.
        from_epoch = (
            _to_utc_unix_timestamp(from_ts, "from_ts")
            if from_ts is not None
            else None
        )
        until_epoch = (
            _to_utc_unix_timestamp(until_ts, "until_ts")
            if until_ts is not None
            else None
        )
        # Catch inverted time ranges early instead of issuing a pointless API call.
        if (
            from_epoch is not None
            and until_epoch is not None
            and from_epoch > until_epoch
        ):
            raise ValueError("from_ts must be earlier than or equal to until_ts.")

        # Preserve existing offset (`start`) and page size (`length`) query parameters.
        params: Dict[str, Any] = {"length": limit, "start": offset}
        # Attach domain filter only when a non-empty string is given.
        if domain:
            params["domain"] = domain
        # Attach DNS status filter only when a non-empty string is given.
        if status:
            params["status"] = status
        # Strip surrounding whitespace from client_ip and forward when non-empty.
        if client_ip is not None:
            cleaned_client_ip = client_ip.strip()
            if cleaned_client_ip:
                params["client_ip"] = cleaned_client_ip
        # Forward UTC Unix timestamp range parameters using Pi-hole v6 names.
        if from_epoch is not None:
            params["from"] = from_epoch
        if until_epoch is not None:
            params["until"] = until_epoch
        # Forward cursor ID when callers request cursor-based pagination.
        if cursor is not None:
            params["cursor"] = cursor

        # Execute authenticated GET /api/queries request through shared retry wrapper.
        response = await self._request("GET", "/api/queries", params=params)
        # Decode JSON safely and ensure top-level payload is a dictionary.
        try:
            data = response.json()
        except ValueError as exc:
            raise PiholeError("Pi-hole /api/queries returned invalid JSON.") from exc

        if not isinstance(data, dict):
            raise PiholeError(
                "Pi-hole /api/queries returned an unexpected response payload."
            )

        # Default to an empty list when Pi-hole omits or nulls the queries array.
        raw_queries = data.get("queries")
        if not isinstance(raw_queries, list):
            raw_queries = []

        records: List[DNSQueryRecord] = []
        for item in raw_queries:
            # Skip unexpected non-object items so one bad element does not fail the page.
            if not isinstance(item, dict):
                continue

            # Parse Unix epoch timestamp safely even if absent or malformed.
            parsed_time = _parse_utc_timestamp(item.get("time"))

            # Extract client metadata safely when client object is present.
            client_info = item.get("client")
            client_ip_val: Optional[str] = None
            client_name_val: Optional[str] = None
            if isinstance(client_info, dict):
                client_ip_val = client_info.get("ip")
                client_name_val = client_info.get("name")

            # Extract reply type metadata safely when reply object is present.
            reply_info = item.get("reply")
            reply_type: Optional[str] = None
            if isinstance(reply_info, dict):
                reply_type = reply_info.get("type")

            # Parse optional integer query ID safely without throwing on bad values.
            parsed_query_id = _parse_optional_int(item.get("id"))
            records.append(
                DNSQueryRecord(
                    query_id=parsed_query_id,
                    timestamp=parsed_time,
                    domain=str(item.get("domain") or "unknown"),
                    query_type=str(item.get("type") or "UNKNOWN"),
                    status=str(item.get("status") or "UNKNOWN"),
                    client_ip=str(client_ip_val) if client_ip_val else None,
                    client_name=str(client_name_val) if client_name_val else None,
                    reply_type=str(reply_type) if reply_type else None,
                )
            )

        # Parse pagination and buffer metadata safely, tolerating missing/malformed fields.
        parsed_cursor = _parse_optional_int(data.get("cursor"))
        parsed_earliest = _parse_utc_timestamp(data.get("earliest_timestamp"))
        total_records = _parse_non_negative_int(
            data.get("recordsTotal"), default=len(records)
        )
        filtered_records = _parse_non_negative_int(
            data.get("recordsFiltered"), default=len(records)
        )

        return DNSQueryPage(
            queries=records,
            total_records=total_records,
            filtered_records=filtered_records,
            cursor=parsed_cursor,
            earliest_timestamp=parsed_earliest,
        )

    @staticmethod
    def _parse_domain_rule(
        raw: Dict[str, Any],
        fallback_type: Literal["allow", "deny"],
        fallback_kind: Literal["exact", "regex"] = "exact",
    ) -> DNSDomainRule:
        """Convert a Pi-hole domain JSON record into a normalized `DNSDomainRule`."""
        rule_type = raw.get("type", fallback_type)
        kind = raw.get("kind", fallback_kind)
        return DNSDomainRule(
            domain=str(raw.get("domain", "")),
            rule_type="allow" if rule_type == "allow" else "deny",
            kind="regex" if kind == "regex" else "exact",
            comment=raw.get("comment") if isinstance(raw.get("comment"), str) else None,
            enabled=bool(raw.get("enabled", True)),
            groups=_parse_group_ids(raw.get("groups")),
        )

    @staticmethod
    def _parse_group(raw: Dict[str, Any]) -> PiholeGroup:
        """Convert a Pi-hole `/api/groups` JSON record into `PiholeGroup` safely."""
        return PiholeGroup(
            id=_parse_optional_int(raw.get("id")),
            name=str(raw.get("name", "")),
            comment=raw.get("comment") if isinstance(raw.get("comment"), str) else None,
            enabled=bool(raw.get("enabled", True)),
        )

    @staticmethod
    def _parse_client(raw: Dict[str, Any]) -> PiholeClient:
        """Convert a Pi-hole `/api/clients` JSON record into `PiholeClient` safely."""
        return PiholeClient(
            id=_parse_optional_int(raw.get("id")),
            client=str(raw.get("client", "")),
            comment=raw.get("comment") if isinstance(raw.get("comment"), str) else None,
            groups=_parse_group_ids(raw.get("groups")),
            name=raw.get("name") if isinstance(raw.get("name"), str) else None,
        )

    @staticmethod
    def _parse_filter_list(
        raw: Dict[str, Any],
        fallback_type: Literal["allow", "block"] = "block",
    ) -> PiholeFilterList:
        """Convert a Pi-hole `/api/lists` JSON record into `PiholeFilterList` safely."""
        raw_type = raw.get("type", fallback_type)
        resolved_type: Literal["allow", "block"] = (
            "allow" if raw_type == "allow" else "block"
        )
        return PiholeFilterList(
            id=_parse_optional_int(raw.get("id")),
            address=str(raw.get("address", "")),
            list_type=resolved_type,
            comment=raw.get("comment") if isinstance(raw.get("comment"), str) else None,
            groups=_parse_group_ids(raw.get("groups")),
            enabled=bool(raw.get("enabled", True)),
        )

    async def list_domain_rules(
        self,
        rule_type: Literal["allow", "deny"],
        kind: Literal["exact", "regex"] = "exact",
        group_id: Optional[int] = None,
    ) -> List[DNSDomainRule]:
        """List allow or deny rules (`exact` or `regex`), optionally filtered by group ID."""
        validated_type = _validate_domain_type(rule_type)
        validated_kind = _validate_domain_kind(kind)
        if group_id is not None and (
            isinstance(group_id, bool) or not isinstance(group_id, int) or group_id < 0
        ):
            raise ValueError(f"Invalid Pi-hole group ID: {group_id!r}. Expected integer >= 0.")

        response = await self._request(
            "GET", f"/api/domains/{validated_type}/{validated_kind}"
        )
        data = _parse_json_dict(response, f"/api/domains/{validated_type}/{validated_kind}")
        raw_domains = data.get("domains")
        if not isinstance(raw_domains, list):
            return []

        rules = [
            self._parse_domain_rule(item, validated_type, validated_kind)
            for item in raw_domains
            if isinstance(item, dict)
        ]
        if group_id is not None:
            return [rule for rule in rules if group_id in rule.groups]
        return rules

    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
        kind: Literal["exact", "regex"] = "exact",
        groups: Optional[Sequence[int]] = None,
        enabled: bool = True,
    ) -> DNSDomainRule:
        """Add an exact or regex allow/deny rule via `POST /api/domains/{type}/{kind}`."""
        validated_type = _validate_domain_type(rule_type)
        validated_kind = _validate_domain_kind(kind)
        validated_domain = _validate_domain_for_kind(domain, validated_kind)

        body: Dict[str, Any] = {"domain": validated_domain}
        if comment is not None:
            body["comment"] = comment
        # Preserve explicit group IDs (including `groups=[]`), defaulting only when supplied.
        if groups is not None:
            body["groups"] = _validate_group_ids(groups)
        if not enabled:
            body["enabled"] = False

        response = await self._request(
            "POST",
            f"/api/domains/{validated_type}/{validated_kind}",
            json_body=body,
        )
        data = _parse_json_dict(
            response, f"/api/domains/{validated_type}/{validated_kind}"
        )
        _check_processed_errors(data, f"POST /api/domains/{validated_type}/{validated_kind}")

        domains = data.get("domains")
        if isinstance(domains, list) and domains and isinstance(domains[0], dict):
            return self._parse_domain_rule(domains[0], validated_type, validated_kind)

        return DNSDomainRule(
            domain=validated_domain,
            rule_type=validated_type,
            kind=validated_kind,
            comment=comment,
            enabled=bool(enabled),
            groups=_validate_group_ids(groups) if groups is not None else [],
        )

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
        Update a domain rule via `PUT /api/domains/{type}/{kind}/{domain}`.

        Fetches the existing rule when any field is omitted so Pi-hole's PUT
        replacement semantics never silently discard `comment`, `groups`, or `enabled`.
        """
        validated_type = _validate_domain_type(rule_type)
        validated_kind = _validate_domain_kind(kind)
        validated_domain = _validate_domain_for_kind(domain, validated_kind)
        encoded_domain = _encode_path_segment(validated_domain)

        resolved_new_type = (
            _validate_domain_type(new_rule_type)
            if new_rule_type is not None
            else validated_type
        )
        resolved_new_kind = (
            _validate_domain_kind(new_kind)
            if new_kind is not None
            else validated_kind
        )

        # Fetch existing rule whenever any PUT-required attribute was omitted.
        existing: Optional[DNSDomainRule] = None
        if groups is None or comment is _UNSET or enabled is None:
            get_resp = await self._request(
                "GET",
                f"/api/domains/{validated_type}/{validated_kind}/{encoded_domain}",
                allow_404=True,
            )
            if get_resp.status_code == 404:
                raise PiholeNotFoundError(
                    f"Pi-hole domain rule '{validated_domain}' ({validated_type}/{validated_kind}) was not found."
                )
            get_data = _parse_json_dict(
                get_resp,
                f"/api/domains/{validated_type}/{validated_kind}/{encoded_domain}",
            )
            existing_rows = get_data.get("domains")
            if not isinstance(existing_rows, list) or not existing_rows or not isinstance(
                existing_rows[0], dict
            ):
                raise PiholeNotFoundError(
                    f"Pi-hole domain rule '{validated_domain}' ({validated_type}/{validated_kind}) was not found."
                )
            existing = self._parse_domain_rule(
                existing_rows[0], validated_type, validated_kind
            )

        resolved_groups = (
            _validate_group_ids(groups)
            if groups is not None
            else (existing.groups if existing is not None else [])
        )
        resolved_comment = (
            existing.comment if (comment is _UNSET and existing is not None) else comment
        )
        resolved_enabled = (
            bool(enabled)
            if enabled is not None
            else (existing.enabled if existing is not None else True)
        )

        body: Dict[str, Any] = {
            "type": resolved_new_type,
            "kind": resolved_new_kind,
            "comment": resolved_comment,
            "groups": resolved_groups,
            "enabled": resolved_enabled,
        }
        response = await self._request(
            "PUT",
            f"/api/domains/{validated_type}/{validated_kind}/{encoded_domain}",
            json_body=body,
            allow_404=True,
        )
        if response.status_code == 404:
            raise PiholeNotFoundError(
                f"Pi-hole domain rule '{validated_domain}' ({validated_type}/{validated_kind}) was not found."
            )
        data = _parse_json_dict(
            response, f"PUT /api/domains/{validated_type}/{validated_kind}"
        )
        _check_processed_errors(data, "PUT /api/domains")

        domains = data.get("domains")
        if isinstance(domains, list) and domains and isinstance(domains[0], dict):
            return self._parse_domain_rule(
                domains[0], resolved_new_type, resolved_new_kind
            )

        return DNSDomainRule(
            domain=validated_domain,
            rule_type=resolved_new_type,
            kind=resolved_new_kind,
            comment=resolved_comment,
            enabled=resolved_enabled,
            groups=resolved_groups,
        )

    async def remove_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        kind: Literal["exact", "regex"] = "exact",
    ) -> bool:
        """Delete a domain rule via `DELETE /api/domains/{type}/{kind}/{domain}`."""
        validated_type = _validate_domain_type(rule_type)
        validated_kind = _validate_domain_kind(kind)
        validated_domain = _validate_domain_for_kind(domain, validated_kind)
        encoded_domain = _encode_path_segment(validated_domain)

        response = await self._request(
            "DELETE",
            f"/api/domains/{validated_type}/{validated_kind}/{encoded_domain}",
            allow_404=True,
        )
        return response.status_code != 404

    # ------------------------------------------------------------------
    # Group Management Methods (`/api/groups`)
    # ------------------------------------------------------------------

    async def list_groups(self) -> List[PiholeGroup]:
        """List all Pi-hole policy groups via `GET /api/groups`."""
        response = await self._request("GET", "/api/groups")
        data = _parse_json_dict(response, "GET /api/groups")
        raw_groups = data.get("groups")
        if not isinstance(raw_groups, list):
            return []
        return [
            self._parse_group(item)
            for item in raw_groups
            if isinstance(item, dict)
        ]

    async def get_group(self, name: str) -> Optional[PiholeGroup]:
        """Fetch a single Pi-hole group via `GET /api/groups/{name}`, or return None."""
        validated_name = _validate_group_name(name)
        encoded_name = _encode_path_segment(validated_name)

        response = await self._request(
            "GET", f"/api/groups/{encoded_name}", allow_404=True
        )
        if response.status_code == 404:
            return None

        data = _parse_json_dict(response, f"GET /api/groups/{validated_name}")
        raw_groups = data.get("groups")
        if not isinstance(raw_groups, list) or not raw_groups or not isinstance(
            raw_groups[0], dict
        ):
            return None
        return self._parse_group(raw_groups[0])

    async def create_group(
        self,
        name: str,
        comment: Optional[str] = None,
        enabled: bool = True,
    ) -> PiholeGroup:
        """Create a Pi-hole policy group via `POST /api/groups`."""
        validated_name = _validate_group_name(name)
        body: Dict[str, Any] = {
            "name": validated_name,
            "comment": comment,
            "enabled": bool(enabled),
        }
        response = await self._request("POST", "/api/groups", json_body=body)
        data = _parse_json_dict(response, "POST /api/groups")
        _check_processed_errors(data, "POST /api/groups")

        raw_groups = data.get("groups")
        if isinstance(raw_groups, list) and raw_groups and isinstance(raw_groups[0], dict):
            return self._parse_group(raw_groups[0])

        return PiholeGroup(
            id=None,
            name=validated_name,
            comment=comment,
            enabled=bool(enabled),
        )

    async def update_group(
        self,
        current_name: str,
        new_name: Optional[str] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
    ) -> PiholeGroup:
        """
        Replace a Pi-hole group via `PUT /api/groups/{name}` while preserving
        existing `name`, `comment`, and `enabled` values when omitted.
        """
        validated_current = _validate_group_name(current_name)
        encoded_current = _encode_path_segment(validated_current)
        validated_new_name = (
            _validate_group_name(new_name)
            if new_name is not None
            else validated_current
        )

        # Fetch existing group when comment or enabled is omitted so PUT does not wipe fields.
        existing: Optional[PiholeGroup] = None
        if comment is _UNSET or enabled is None:
            existing = await self.get_group(validated_current)
            if existing is None:
                raise PiholeError(f"Pi-hole group '{validated_current}' was not found.")

        resolved_comment = (
            existing.comment if (comment is _UNSET and existing is not None) else comment
        )
        resolved_enabled = (
            bool(enabled)
            if enabled is not None
            else (existing.enabled if existing is not None else True)
        )

        body: Dict[str, Any] = {
            "name": validated_new_name,
            "comment": resolved_comment,
            "enabled": resolved_enabled,
        }
        response = await self._request(
            "PUT", f"/api/groups/{encoded_current}", json_body=body
        )
        data = _parse_json_dict(response, f"PUT /api/groups/{validated_current}")
        _check_processed_errors(data, "PUT /api/groups")

        raw_groups = data.get("groups")
        if isinstance(raw_groups, list) and raw_groups and isinstance(raw_groups[0], dict):
            return self._parse_group(raw_groups[0])

        return PiholeGroup(
            id=existing.id if existing is not None else None,
            name=validated_new_name,
            comment=resolved_comment,
            enabled=resolved_enabled,
        )

    async def delete_group(self, name: str) -> bool:
        """
        Delete a managed Pi-hole group via `DELETE /api/groups/{name}`.

        Explicitly protects the built-in `Default` group (ID 0) from deletion.
        """
        validated_name = _validate_group_name(name)
        if validated_name.lower() == "default":
            raise ValueError("Built-in 'Default' group (ID 0) cannot be deleted.")

        encoded_name = _encode_path_segment(validated_name)
        response = await self._request(
            "DELETE", f"/api/groups/{encoded_name}", allow_404=True
        )
        return response.status_code != 404

    # ------------------------------------------------------------------
    # Client Management Methods (`/api/clients`)
    # ------------------------------------------------------------------

    async def list_clients(self) -> List[PiholeClient]:
        """List all Pi-hole client records via `GET /api/clients`."""
        response = await self._request("GET", "/api/clients")
        data = _parse_json_dict(response, "GET /api/clients")
        raw_clients = data.get("clients")
        if not isinstance(raw_clients, list):
            return []
        return [
            self._parse_client(item)
            for item in raw_clients
            if isinstance(item, dict)
        ]

    async def get_client(self, client: str) -> Optional[PiholeClient]:
        """Fetch a single Pi-hole client via `GET /api/clients/{client}`, or return None."""
        validated_client = _validate_client_identifier(client)
        encoded_client = _encode_path_segment(validated_client)

        response = await self._request(
            "GET", f"/api/clients/{encoded_client}", allow_404=True
        )
        if response.status_code == 404:
            return None

        data = _parse_json_dict(response, f"GET /api/clients/{validated_client}")
        raw_clients = data.get("clients")
        if not isinstance(raw_clients, list) or not raw_clients or not isinstance(
            raw_clients[0], dict
        ):
            return None
        return self._parse_client(raw_clients[0])

    async def create_client(
        self,
        client: str,
        groups: Optional[Sequence[int]] = None,
        comment: Optional[str] = None,
    ) -> PiholeClient:
        """
        Enroll a client in Pi-hole via `POST /api/clients`.

        Defaults to `[0]` (Default group) ONLY when `groups is None`; an explicit
        empty list `groups=[]` is preserved as `[]` (no blocking groups).
        """
        validated_client = _validate_client_identifier(client)
        # Preserve `[]` explicitly when caller requests zero blocking groups.
        target_groups = _validate_group_ids(groups, default=[0])

        body: Dict[str, Any] = {
            "client": validated_client,
            "comment": comment,
            "groups": target_groups,
        }
        response = await self._request("POST", "/api/clients", json_body=body)
        data = _parse_json_dict(response, "POST /api/clients")
        _check_processed_errors(data, "POST /api/clients")

        raw_clients = data.get("clients")
        if isinstance(raw_clients, list) and raw_clients and isinstance(
            raw_clients[0], dict
        ):
            return self._parse_client(raw_clients[0])

        return PiholeClient(
            id=None,
            client=validated_client,
            comment=comment,
            groups=target_groups,
        )

    async def update_client(
        self,
        client: str,
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
    ) -> PiholeClient:
        """
        Update a Pi-hole client via `PUT /api/clients/{client}` while preserving
        existing `comment` or `groups` when omitted. Explicit `groups=[]` is preserved.
        """
        validated_client = _validate_client_identifier(client)
        encoded_client = _encode_path_segment(validated_client)

        existing: Optional[PiholeClient] = None
        if groups is None or comment is _UNSET:
            existing = await self.get_client(validated_client)
            if existing is None:
                raise PiholeError(f"Pi-hole client '{validated_client}' was not found.")

        resolved_groups = (
            _validate_group_ids(groups)
            if groups is not None
            else (existing.groups if existing is not None else [])
        )
        resolved_comment = (
            existing.comment if (comment is _UNSET and existing is not None) else comment
        )

        body: Dict[str, Any] = {
            "comment": resolved_comment,
            "groups": resolved_groups,
        }
        response = await self._request(
            "PUT", f"/api/clients/{encoded_client}", json_body=body
        )
        data = _parse_json_dict(response, f"PUT /api/clients/{validated_client}")
        _check_processed_errors(data, "PUT /api/clients")

        raw_clients = data.get("clients")
        if isinstance(raw_clients, list) and raw_clients and isinstance(
            raw_clients[0], dict
        ):
            return self._parse_client(raw_clients[0])

        return PiholeClient(
            id=existing.id if existing is not None else None,
            client=validated_client,
            comment=resolved_comment,
            groups=resolved_groups,
            name=existing.name if existing is not None else None,
        )

    async def delete_client(self, client: str) -> bool:
        """Remove a Pi-hole client enrollment via `DELETE /api/clients/{client}`."""
        validated_client = _validate_client_identifier(client)
        encoded_client = _encode_path_segment(validated_client)

        response = await self._request(
            "DELETE", f"/api/clients/{encoded_client}", allow_404=True
        )
        return response.status_code != 404

    # ------------------------------------------------------------------
    # Filter List Management Methods (`/api/lists`)
    # ------------------------------------------------------------------

    async def list_filter_lists(
        self, list_type: Optional[Literal["allow", "block"]] = None
    ) -> List[PiholeFilterList]:
        """List blocklists and/or allowlists via `GET /api/lists`."""
        validated_type: Optional[Literal["allow", "block"]] = (
            _validate_list_type(list_type) if list_type is not None else None
        )
        params: Optional[Dict[str, Any]] = (
            {"type": validated_type} if validated_type is not None else None
        )

        response = await self._request("GET", "/api/lists", params=params)
        data = _parse_json_dict(response, "GET /api/lists")
        raw_lists = data.get("lists")
        if not isinstance(raw_lists, list):
            return []

        parsed = [
            self._parse_filter_list(item, fallback_type=validated_type or "block")
            for item in raw_lists
            if isinstance(item, dict)
        ]
        if validated_type is not None:
            return [entry for entry in parsed if entry.list_type == validated_type]
        return parsed

    async def _get_filter_list(
        self, address: str, list_type: Literal["allow", "block"]
    ) -> Optional[PiholeFilterList]:
        """Fetch a single Pi-hole filter list by URL and polarity (`?type=allow|block`)."""
        encoded_address = _encode_path_segment(address)
        response = await self._request(
            "GET",
            f"/api/lists/{encoded_address}",
            params={"type": list_type},
            allow_404=True,
        )
        if response.status_code == 404:
            return None

        data = _parse_json_dict(response, "GET /api/lists/{list}")
        raw_lists = data.get("lists")
        if not isinstance(raw_lists, list) or not raw_lists or not isinstance(
            raw_lists[0], dict
        ):
            return None
        return self._parse_filter_list(raw_lists[0], fallback_type=list_type)

    async def create_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Optional[str] = None,
        enabled: bool = True,
    ) -> PiholeFilterList:
        """Add a filter list subscription via `POST /api/lists`."""
        validated_address = _validate_list_address(address)
        validated_type = _validate_list_type(list_type)
        # Preserve `[]` explicitly when caller intends empty group membership.
        target_groups = _validate_group_ids(groups, default=[0])

        body: Dict[str, Any] = {
            "address": validated_address,
            "type": validated_type,
            "comment": comment,
            "groups": target_groups,
            "enabled": bool(enabled),
        }
        response = await self._request("POST", "/api/lists", json_body=body)
        data = _parse_json_dict(response, "POST /api/lists")
        _check_processed_errors(data, "POST /api/lists")

        raw_lists = data.get("lists")
        if isinstance(raw_lists, list) and raw_lists and isinstance(raw_lists[0], dict):
            return self._parse_filter_list(raw_lists[0], fallback_type=validated_type)

        return PiholeFilterList(
            id=None,
            address=validated_address,
            list_type=validated_type,
            comment=comment,
            groups=target_groups,
            enabled=bool(enabled),
        )

    async def update_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
        groups: Optional[Sequence[int]] = None,
        comment: Any = _UNSET,
        enabled: Optional[bool] = None,
    ) -> PiholeFilterList:
        """
        Update a filter list via `PUT /api/lists/{list}?type=allow|block` while
        preserving omitted `comment`, `groups`, and `enabled` values.
        """
        validated_address = _validate_existing_list_address(address)
        validated_type = _validate_list_type(list_type)
        encoded_address = _encode_path_segment(validated_address)

        try:
            validate_list_address(validated_address)
            is_strict_https = True
        except ValueError:
            is_strict_https = False

        existing: Optional[PiholeFilterList] = None
        if not is_strict_https or groups is None or comment is _UNSET or enabled is None:
            existing = await self._get_filter_list(validated_address, validated_type)
            if existing is None:
                if not is_strict_https:
                    raise ValueError(
                        "Only existing filter-list subscriptions may use non-HTTPS or restricted addresses."
                    )
                raise PiholeNotFoundError(
                    f"Pi-hole {validated_type} list '{validated_address}' was not found."
                )

        resolved_groups = (
            _validate_group_ids(groups)
            if groups is not None
            else (existing.groups if existing is not None else [])
        )
        resolved_comment = (
            existing.comment if (comment is _UNSET and existing is not None) else comment
        )
        resolved_enabled = (
            bool(enabled)
            if enabled is not None
            else (existing.enabled if existing is not None else True)
        )

        body: Dict[str, Any] = {
            "type": validated_type,
            "comment": resolved_comment,
            "groups": resolved_groups,
            "enabled": resolved_enabled,
        }
        response = await self._request(
            "PUT",
            f"/api/lists/{encoded_address}",
            params={"type": validated_type},
            json_body=body,
            allow_404=True,
        )
        if response.status_code == 404:
            raise PiholeNotFoundError(
                f"Pi-hole {validated_type} list '{validated_address}' was not found."
            )
        data = _parse_json_dict(response, "PUT /api/lists/{list}")
        _check_processed_errors(data, "PUT /api/lists")

        raw_lists = data.get("lists")
        if isinstance(raw_lists, list) and raw_lists and isinstance(raw_lists[0], dict):
            return self._parse_filter_list(raw_lists[0], fallback_type=validated_type)

        return PiholeFilterList(
            id=existing.id if existing is not None else None,
            address=validated_address,
            list_type=validated_type,
            comment=resolved_comment,
            groups=resolved_groups,
            enabled=resolved_enabled,
        )

    async def delete_filter_list(
        self,
        address: str,
        list_type: Literal["allow", "block"] = "block",
    ) -> bool:
        """Delete a filter list via `DELETE /api/lists/{list}?type=allow|block`."""
        validated_address = _validate_existing_list_address(address)
        validated_type = _validate_list_type(list_type)

        try:
            validate_list_address(validated_address)
            is_strict_https = True
        except ValueError:
            is_strict_https = False

        if not is_strict_https:
            existing = await self._get_filter_list(validated_address, validated_type)
            if existing is None:
                raise ValueError(
                    "Only existing filter-list subscriptions may use non-HTTPS or restricted addresses."
                )

        encoded_address = _encode_path_segment(validated_address)

        response = await self._request(
            "DELETE",
            f"/api/lists/{encoded_address}",
            params={"type": validated_type},
            allow_404=True,
        )
        return response.status_code != 404

    async def trigger_gravity_update(self) -> str:
        """Call `POST /api/action/gravity` to rebuild Pi-hole's blocklist database."""
        # Gravity downloads external lists and can take longer than standard 10s calls
        response = await self._request(
            "POST",
            "/api/action/gravity",
            timeout_override=60.0,
        )
        # Pi-hole v6 streams plain-text gravity progress; return final non-empty line or default
        lines = [line.strip() for line in response.text.splitlines() if line.strip()]
        return lines[-1] if lines else "Gravity update completed."

    async def terminate_session(self) -> None:
        """
        Terminate the cached Pi-hole session cleanly via `DELETE /api/auth`.

        Sending an explicit logout frees the server-side session slot in Pi-hole
        instead of leaving stale sessions active until timeout. If the underlying
        `httpx.AsyncClient` is already closed, the HTTP request is skipped because
        a closed client rejects new requests with `RuntimeError`.
        """
        async with self._auth_lock:
            if not self._sid or not self._csrf:
                # Discard any partial token state and skip logout when no active session exists
                self._sid = None
                self._csrf = None
                return

            if self._client.is_closed:
                # A closed httpx.AsyncClient cannot send HTTP requests; clear local tokens only
                self._sid = None
                self._csrf = None
                return

            try:
                await self._client.delete(
                    "/api/auth",
                    headers={"X-FTL-SID": self._sid, "X-FTL-CSRF": self._csrf},
                )
            except httpx.HTTPError:
                # Best-effort logout during shutdown; ignore transient transport errors
                pass
            finally:
                # Always discard cached credentials so subsequent calls never reuse a dead SID/CSRF
                self._sid = None
                self._csrf = None

    async def close(self) -> None:
        """
        Terminate any active Pi-hole session and close the `httpx.AsyncClient` pool.

        Runs `aclose()` inside a `finally` block so pooled sockets are still
        released even if session termination raises an unexpected error. Repeated
        calls remain safe because `terminate_session()` clears and skips absent
        tokens and `httpx.AsyncClient.aclose()` is idempotent once closed.
        """
        try:
            await self.terminate_session()
        finally:
            try:
                # Close transport connections even if terminate_session() raised unexpectedly
                await self._client.aclose()
            finally:
                # Ensure no stale auth tokens remain if terminate_session was mocked or failed early
                self._sid = None
                self._csrf = None


# Shared singleton Pi-hole adapter configured from environment variables
pihole_adapter = PiholeV6Adapter(
    base_url=settings.PIHOLE_BASE_URL,
    api_password=settings.PIHOLE_API_PASSWORD,
)
