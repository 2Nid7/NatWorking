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
from typing import Any, Dict, List, Literal, Optional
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
    ) -> DNSQueryPage:
        """Query `GET /api/queries` with pagination and optional filters."""
        params: Dict[str, Any] = {"length": limit, "start": offset}
        if domain:
            params["domain"] = domain
        if status:
            params["status"] = status

        response = await self._request("GET", "/api/queries", params=params)
        data = response.json()
        raw_queries = data.get("queries") or []

        records: List[DNSQueryRecord] = []
        for item in raw_queries:
            if not isinstance(item, dict):
                continue

            # Parse Unix epoch timestamp safely even if absent or malformed
            raw_time = item.get("time")
            parsed_time: Optional[datetime] = None
            if isinstance(raw_time, (int, float)):
                parsed_time = datetime.fromtimestamp(float(raw_time), tz=timezone.utc)

            client_info = item.get("client")
            client_ip: Optional[str] = None
            client_name: Optional[str] = None
            if isinstance(client_info, dict):
                client_ip = client_info.get("ip")
                client_name = client_info.get("name")

            reply_info = item.get("reply")
            reply_type: Optional[str] = None
            if isinstance(reply_info, dict):
                reply_type = reply_info.get("type")

            raw_id = item.get("id")
            records.append(
                DNSQueryRecord(
                    query_id=int(raw_id) if raw_id is not None else None,
                    timestamp=parsed_time,
                    domain=str(item.get("domain") or "unknown"),
                    query_type=str(item.get("type") or "UNKNOWN"),
                    status=str(item.get("status") or "UNKNOWN"),
                    client_ip=str(client_ip) if client_ip else None,
                    client_name=str(client_name) if client_name else None,
                    reply_type=str(reply_type) if reply_type else None,
                )
            )

        return DNSQueryPage(
            queries=records,
            total_records=int(data.get("recordsTotal", len(records))),
            filtered_records=int(data.get("recordsFiltered", len(records))),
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
