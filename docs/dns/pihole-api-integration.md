# Pi-hole v6 API Integration Guide (FastAPI)

> **Purpose:** Explains how LANShield's Python/FastAPI backend communicates securely with Pi-hole v6 without modifying Pi-hole's internal files directly.

---

## 1. Architecture Overview (Beginner-Friendly)

Instead of putting Pi-hole HTTP calls inside FastAPI route handlers, LANShield separates responsibilities into **three clean layers**:

```text
HTTP Request (Bearer JWT)
        │
        ▼
1. FastAPI Router (`backend/app/api/v1/dns.py`)
   - Authenticates admin (`require_admin`)
   - Validates input with Pydantic (`schemas/dns.py`)
   - Writes PostgreSQL audit logs (`audit_logs`)
        │
        ▼
2. Business Service (`backend/app/services/dns_service.py`)
   - Coordinates concurrent Pi-hole calls (`asyncio.gather`)
   - Maps normalized dataclasses to JSON responses
        │
        ▼
3. Integration Adapter (`backend/app/integrations/pihole/client.py`)
   - Implements abstract `DNSProvider` (`base.py`)
   - Manages `httpx.AsyncClient` connection pool
   - Handles `/api/auth` session login, `401` refresh, and `DELETE /api/auth`
        │
        ▼
Pi-hole v6 REST API (`http://127.0.0.1:8080/api/*`)
```

**Why this matters:**
- Your business logic (`DNSService`) only depends on the abstract `DNSProvider` interface (`base.py`), not Pi-hole's raw JSON fields.
- All Pi-hole secrets stay on the backend inside `.env` (`PIHOLE_BASE_URL` and `PIHOLE_API_PASSWORD`).

---

## 2. How Pi-hole v6 Session Lifecycle Works in `PiholeV6Adapter`

1. **Lazy Authentication (`_authenticate`):**
   - On the first API call, `PiholeV6Adapter` sends `POST /api/auth` with `PIHOLE_API_PASSWORD`.
   - Pi-hole responds with a Session ID (`sid`) and CSRF token (`csrf`), which `PiholeV6Adapter` caches in memory under an `asyncio.Lock` so simultaneous requests never log in twice.
2. **Automatic Expired-Session Recovery (`_request`):**
   - Every request attaches `X-FTL-SID` and `X-FTL-CSRF`.
   - If Pi-hole returns `401 Unauthorized` (session expired), `_request` automatically calls `_authenticate(force_refresh=True)` once and retries the request transparently.
3. **Clean Session Termination (`terminate_session` / `close`):**
   - During FastAPI shutdown (`lifespan` in `main.py`), `pihole_adapter.close()` sends `DELETE /api/auth` to close the Pi-hole session cleanly and closes the `httpx.AsyncClient` pool.
4. **Credential Safety:**
   - Passwords, `sid`, and `csrf` tokens are **never** written to logs or returned in error messages. Transport/HTTP errors are translated into `PiholeConnectionError` (`503`) or `PiholeAuthError` (`502`).

---

## 3. Server-Side Query Filtering & UTC Normalization (`get_recent_queries`)

`PiholeV6Adapter.get_recent_queries()` delegates filtering and pagination directly to Pi-hole v6's `GET /api/queries` instead of pulling full query buffers into FastAPI memory:

- **Filters forwarded:** `length` (`limit`), `start` (`offset`), `domain`, `status`, `client_ip`, `from` (`from_ts`), `until` (`until_ts`), and `cursor`.
- **Timezone safety:** `from_ts` and `until_ts` must be **timezone-aware** Python `datetime` values (such as UTC or an explicit offset like `+05:30`). The adapter converts them to UTC Unix epoch timestamps and explicitly rejects naive `datetime` values (`ValueError`) so local server time is never silently mistaken for UTC.
- **Metadata safety:** Returned `DNSQueryPage` preserves `queries`, `total_records`, and `filtered_records`, and safely parses optional `cursor` and UTC `earliest_timestamp` values (tolerating absent or malformed fields cleanly).
