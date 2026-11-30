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

---

## 4. Groups, Clients, Filter Lists & Group-Scoped Domain Rules (Step 9.6.2)

> **Scope Notice:** Step 9.6.2 implements **adapter capabilities only** (`DNSProvider` + `PiholeV6Adapter`). It does **not** automatically synchronize device IPs or enforce per-device policies against the live Pi-hole container yet.

### New & Extended Dataclasses (`base.py`)
- **`PiholeGroup(id, name, comment, enabled)`** — Represents a `/api/groups` record (`id=0` is Pi-hole's built-in `Default` group).
- **`PiholeClient(id, client, comment, groups, name)`** — Represents a `/api/clients` enrollment across IPv4, IPv6, MAC, hostname, or interface identifiers.
- **`PiholeFilterList(id, address, list_type, comment, groups, enabled)`** — Represents a `/api/lists` blocklist (`block`) or allowlist (`allow`).
- **`DNSDomainRule(..., groups=[])`** — Extended with `groups: List[int]` (defaulting to `[]` for legacy constructor compatibility).

### New `DNSProvider` & `PiholeV6Adapter` Methods
*(Extension methods raise `NotImplementedError` by default on `DNSProvider` so existing read/filter test fakes do not break.)*
- **Groups (`/api/groups`, `/api/groups/{name}`):** `list_groups()`, `get_group(name)`, `create_group(name, comment, enabled)`, `update_group(current_name, new_name, comment, enabled)`, `delete_group(name)` (explicitly prevents deleting built-in `"Default"` group).
- **Clients (`/api/clients`, `/api/clients/{client}`):** `list_clients()`, `get_client(client)`, `create_client(client, groups, comment)`, `update_client(client, groups, comment)`, `delete_client(client)`.
- **Filter Lists (`/api/lists`, `/api/lists/{list}?type=allow|block`):** `list_filter_lists(list_type)`, `create_filter_list(address, list_type, groups, comment, enabled)`, `update_filter_list(address, list_type, groups, comment, enabled)`, `delete_filter_list(address, list_type)`.
- **Domain Rules (`/api/domains/{type}/{kind}`, `/api/domains/{type}/{kind}/{domain}`):** Extended `list_domain_rules()`, `add_domain_rule()`, `remove_domain_rule()` to support `kind="exact"|"regex"` and `groups`, plus added `update_domain_rule()`.

### Group Membership & Empty `groups: []` Semantics
- `groups: [0]` assigns the built-in `Default` group.
- `groups: [group_id, ...]` assigns the specified custom/strict group IDs.
- `groups: []` assigns **zero blocking groups** (effective bypass). When `create_client(..., groups=[])` or `update_client(..., groups=[])` is called, `PiholeV6Adapter` sends `"groups": []` explicitly and **never** substitutes `[0]`. (Only `groups=None` on `create_client` / `create_filter_list` defaults to `[0]`.)

### Critical `PUT` Property Preservation
Pi-hole v6 `PUT` endpoints replace the target item rather than patching individual fields. Whenever optional fields (`comment`, `groups`, `enabled`, `name`, `type`, `kind`) are omitted from `update_group()`, `update_client()`, `update_filter_list()`, or `update_domain_rule()`, `PiholeV6Adapter` reads the current record from Pi-hole first and resends existing values unchanged so nothing is silently wiped.

### Request & Response Examples
```json
// POST /api/clients (explicit empty groups)
{
  "client": "192.168.1.50",
  "comment": "Diagnostic Exemption",
  "groups": []
}

// PUT /api/groups/Kids%20Safe (preserving name and comment when disabling)
{
  "name": "Kids Safe",
  "comment": "Strict filter",
  "enabled": false
}
```

### Validation, URL Safety & Error Handling
All identifiers (group names, integer group IDs `>= 0`, IPv4/IPv6/MAC/hostname/interface clients, HTTP/HTTPS list URLs, exact domains, and compiled regex patterns) are validated before any HTTP call and percent-encoded with `urllib.parse.quote(..., safe="")`. Malformed JSON, non-dict responses, Pi-hole `processed.errors`, and `401`/transport failures raise `PiholeError`, `PiholeAuthError`, or `PiholeConnectionError` without leaking passwords, SIDs, or CSRF tokens.
