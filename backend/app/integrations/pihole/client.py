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
from typing import Any, Dict, List, Literal, Optional, Union
import httpx

from app.core.config import settings
from app.integrations.pihole.base import (
    DNSBlockingState,
    DNSDomainRule,
    DNSProvider,
    DNSQueryPage,
    DNSQueryRecord,
    DNSSummaryStats,
)
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeError,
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
        raw: Dict[str, Any], fallback_type: Literal["allow", "deny"]
    ) -> DNSDomainRule:
        """Convert a Pi-hole domain JSON record into a normalized `DNSDomainRule`."""
        rule_type = raw.get("type", fallback_type)
        kind = raw.get("kind", "exact")
        return DNSDomainRule(
            domain=str(raw.get("domain", "")),
            rule_type="allow" if rule_type == "allow" else "deny",
            kind="regex" if kind == "regex" else "exact",
            comment=raw.get("comment"),
            enabled=bool(raw.get("enabled", True)),
        )

    async def list_domain_rules(
        self, rule_type: Literal["allow", "deny"]
    ) -> List[DNSDomainRule]:
        """List exact allow or deny rules via `GET /api/domains/{type}/exact`."""
        response = await self._request("GET", f"/api/domains/{rule_type}/exact")
        data = response.json()
        raw_domains = data.get("domains") or []
        return [
            self._parse_domain_rule(item, rule_type)
            for item in raw_domains
            if isinstance(item, dict)
        ]

    async def add_domain_rule(
        self,
        domain: str,
        rule_type: Literal["allow", "deny"],
        comment: Optional[str] = None,
    ) -> DNSDomainRule:
        """Add an exact allow or deny domain rule via `POST /api/domains/{type}/exact`."""
        body: Dict[str, Any] = {"domain": domain}
        if comment:
            body["comment"] = comment

        response = await self._request(
            "POST", f"/api/domains/{rule_type}/exact", json_body=body
        )
        data = response.json()
        domains = data.get("domains") or []
        if domains and isinstance(domains[0], dict):
            return self._parse_domain_rule(domains[0], rule_type)

        return DNSDomainRule(
            domain=domain,
            rule_type=rule_type,
            kind="exact",
            comment=comment,
            enabled=True,
        )

    async def remove_domain_rule(
        self, domain: str, rule_type: Literal["allow", "deny"]
    ) -> bool:
        """Delete an exact domain rule via `DELETE /api/domains/{type}/exact/{domain}`."""
        response = await self._request(
            "DELETE",
            f"/api/domains/{rule_type}/exact/{domain}",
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
        """Terminate the cached Pi-hole session cleanly via `DELETE /api/auth`."""
        async with self._auth_lock:
            if not self._sid or not self._csrf:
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
                self._sid = None
                self._csrf = None

    async def close(self) -> None:
        """Terminate any active session and close the `httpx.AsyncClient` pool."""
        await self.terminate_session()
        await self._client.aclose()


# Shared singleton Pi-hole adapter configured from environment variables
pihole_adapter = PiholeV6Adapter(
    base_url=settings.PIHOLE_BASE_URL,
    api_password=settings.PIHOLE_API_PASSWORD,
)
