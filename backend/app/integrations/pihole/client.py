"""
Pi-hole v6 REST API Adapter (`PiholeV6Adapter`).

Uses `httpx.AsyncClient` to communicate with Pi-hole v6's native `/api/*`
endpoints, handling session authentication (`SID` + `CSRF`), automatic `401`
session refresh, and timeouts cleanly.
"""

import asyncio
from typing import Any, Dict, Optional
import httpx

from app.core.config import settings
from app.integrations.pihole.base import (
    DNSBlockingState,
    DNSProvider,
    DNSSummaryStats,
)
from app.integrations.pihole.exceptions import (
    PiholeAuthError,
    PiholeConnectionError,
    PiholeError,
)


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
        # Cached session identifiers returned by POST /api/auth
        self._sid: Optional[str] = None
        self._csrf: Optional[str] = None
        # Lock ensures concurrent FastAPI requests don't race while authenticating
        self._auth_lock = asyncio.Lock()

    async def _authenticate(self, force_refresh: bool = False) -> Dict[str, str]:
        """
        Authenticate with Pi-hole `/api/auth` and return session headers.

        Caches `X-FTL-SID` and `X-FTL-CSRF` in memory until invalidated or expired.
        """
        async with self._auth_lock:
            # Return cached headers immediately if still present and not forced to refresh
            if self._sid and self._csrf and not force_refresh:
                return {"X-FTL-SID": self._sid, "X-FTL-CSRF": self._csrf}

            try:
                response = await self._client.post(
                    "/api/auth",
                    json={"password": self._api_password},
                )
            except httpx.HTTPError as exc:
                raise PiholeConnectionError(
                    f"Could not connect to Pi-hole at {self._base_url}: {exc}"
                ) from exc

            if response.status_code == 401:
                self._sid = None
                self._csrf = None
                raise PiholeAuthError("Pi-hole rejected the configured API password.")

            if response.status_code >= 400:
                raise PiholeError(
                    f"Unexpected Pi-hole auth error (HTTP {response.status_code})."
                )

            payload = response.json()
            session = payload.get("session", {})
            if not session.get("valid") or not session.get("sid"):
                raise PiholeAuthError("Pi-hole returned an invalid session response.")

            # Store session credentials for subsequent API calls
            self._sid = str(session["sid"])
            self._csrf = str(session.get("csrf", ""))
            return {"X-FTL-SID": self._sid, "X-FTL-CSRF": self._csrf}

    async def _request(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
        timeout_override: Optional[float] = None,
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
                    timeout=timeout_override,
                )
        except httpx.HTTPError as exc:
            raise PiholeConnectionError(
                f"Communication error calling Pi-hole {method} {path}: {exc}"
            ) from exc

        if response.status_code == 401:
            raise PiholeAuthError("Pi-hole session unauthorized after refresh.")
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
        """Query `GET /api/stats/summary` and map key metrics cleanly."""
        response = await self._request("GET", "/api/stats/summary")
        data = response.json()
        queries = data.get("queries", {})
        clients = data.get("clients", {})
        gravity = data.get("gravity", {})

        return DNSSummaryStats(
            total_queries=int(queries.get("total", 0)),
            blocked_queries=int(queries.get("blocked", 0)),
            percent_blocked=round(float(queries.get("percent_blocked", 0.0)), 2),
            domains_being_blocked=int(gravity.get("domains_being_blocked", 0)),
            active_clients=int(clients.get("active", 0)),
        )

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

    async def close(self) -> None:
        """Close the underlying `httpx.AsyncClient` connection pool."""
        await self._client.aclose()


# Shared singleton Pi-hole adapter configured from environment variables
pihole_adapter = PiholeV6Adapter(
    base_url=settings.PIHOLE_BASE_URL,
    api_password=settings.PIHOLE_API_PASSWORD,
)
