# LANShield Device Management API Reference (`/api/v1/devices/*`)

> **Authentication & Authorization:** Every endpoint under `/api/v1/devices/*` requires a valid administrator JWT Bearer token (`Authorization: Bearer <access_token>`) from `POST /api/v1/auth/login`.
> - Missing or invalid token -> `401 Unauthorized`
> - Valid token with non-admin role (e.g. `viewer`) -> `403 Forbidden`

> **Configuration Metadata Notice:** `filtering_mode` (`default`, `strict`, `bypass`, `custom`) is stored as configuration metadata only at Stage 3 Step 9.4. Per-device Pi-hole group policy enforcement is not enabled yet.

---

## 1. Endpoints Summary

| Method | Endpoint | Purpose | Status Codes |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/devices` | Register a device (optional MAC & initial IPv4/IPv6 list) | `201`, `401`, `403`, `409`, `422` |
| `GET` | `/api/v1/devices` | Paginated device listing (`limit`, `offset`, `status`, `device_type`) | `200`, `401`, `403`, `422` |
| `GET` | `/api/v1/devices/search` | Search by name, hostname, MAC, or IPv4/IPv6 (`?q=...`) | `200`, `401`, `403`, `422` |
| `GET` | `/api/v1/devices/{device_id}` | Retrieve a single device and its IPs | `200`, `401`, `403`, `404`, `422` |
| `PATCH` | `/api/v1/devices/{device_id}` | Partially update device metadata | `200`, `401`, `403`, `404`, `409`, `422` |
| `DELETE` | `/api/v1/devices/{device_id}` | Delete device & cascade-remove IP associations | `204`, `401`, `403`, `404`, `422` |
| `GET` | `/api/v1/devices/{device_id}/ips` | Retrieve active or full historical IP associations (`?active_only=false`) | `200`, `401`, `403`, `404`, `422` |
| `POST` | `/api/v1/devices/{device_id}/ips` | Associate IPv4/IPv6 or refresh `last_seen_at` if already active | `201`, `401`, `403`, `404`, `409`, `422` |
| `DELETE` | `/api/v1/devices/{device_id}/ips/{ip_address}` | Deactivate an active IP association (`is_active=false`) while preserving history | `200`, `401`, `403`, `404`, `422` |
| `GET` | `/api/v1/devices/{device_id}/queries` | Paginated DNS queries attributed to this device's IP history | `200`, `401`, `403`, `404`, `422`, `500`, `502`, `503` |
| `GET` | `/api/v1/devices/{device_id}/stats` | Bounded retention-window DNS statistics for a device (`window_hours`) | `200`, `401`, `403`, `404`, `422`, `500`, `502`, `503` |

---

## 2. How Device Registration & IP History Flow

1. **Registration (`POST /api/v1/devices`):** FastAPI validates the request body with Pydantic (`DeviceCreateInput`) and delegates to `DeviceService.register_device()`. If no MAC or active IP conflicts exist, PostgreSQL creates the `Device` (with a permanent UUID) and any initial `DeviceIP` rows, then logs `device.register` to `audit_logs`.
2. **IP Association (`POST /api/v1/devices/{id}/ips`):** If the IP is already active on *another* device, FastAPI returns `409 Conflict` instead of silently stealing it. If it is already active on *the same* device, `last_seen_at` is refreshed cleanly.
3. **IP Deactivation (`DELETE /api/v1/devices/{id}/ips/{ip}`):** Sets `is_active = false` and `is_primary = false` rather than deleting the row, preserving historical IP assignments while freeing the IP for future DHCP reuse.
4. **Failure Safety:** Validation (`422`), missing device (`404`), and conflict (`409`) errors never write misleading success rows to `audit_logs`.

---

## 3. Request, Response & `curl` Examples

### Register a Device (`POST /api/v1/devices`)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/devices \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Living Room Smart TV",
    "hostname": "lgwebostv.lan",
    "mac_address": "00:11:22:33:44:55",
    "device_type": "smart_tv",
    "operating_system": "webOS",
    "filtering_mode": "strict",
    "ips": [{"ip_address": "192.168.1.50", "is_primary": true}]
  }'
```

Response (`201 Created`):
```json
{
  "id": "b1f2c3d4-0000-4000-8000-000000000001",
  "name": "Living Room Smart TV",
  "hostname": "lgwebostv.lan",
  "mac_address": "00:11:22:33:44:55",
  "is_randomized_mac": false,
  "device_type": "smart_tv",
  "operating_system": "webOS",
  "vendor": null,
  "registration_source": "manual",
  "status": "active",
  "filtering_mode": "strict",
  "pihole_client_id": null,
  "notes": null,
  "first_seen_at": "2026-11-28T17:15:00Z",
  "last_seen_at": "2026-11-28T17:15:00Z",
  "created_at": "2026-11-28T17:15:00Z",
  "updated_at": "2026-11-28T17:15:00Z",
  "ips": [
    {
      "id": "a9e8d7c6-0000-4000-8000-000000000002",
      "device_id": "b1f2c3d4-0000-4000-8000-000000000001",
      "ip_address": "192.168.1.50",
      "ip_version": 4,
      "is_primary": true,
      "is_active": true,
      "source": "manual",
      "first_seen_at": "2026-11-28T17:15:00Z",
      "last_seen_at": "2026-11-28T17:15:00Z",
      "expires_at": null
    }
  ]
}
```

### Search Devices (`GET /api/v1/devices/search`)
```bash
curl -H "Authorization: Bearer $ACCESS_TOKEN" \
  "http://127.0.0.1:8000/api/v1/devices/search?q=192.168.1"
```

### Associate & Deactivate an IP (`POST` / `DELETE /api/v1/devices/{device_id}/ips`)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/devices/<DEVICE_UUID>/ips \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ip_address": "fd00::50", "is_primary": false}'

curl -X DELETE http://127.0.0.1:8000/api/v1/devices/<DEVICE_UUID>/ips/192.168.1.50 \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

---

## 4. Device DNS Activity Endpoints (Step 9.5.4)

> **Read-Only Audit Policy:** `GET /api/v1/devices/{device_id}/queries` and `GET /api/v1/devices/{device_id}/stats` do not write rows to `audit_logs`.
> **Current Windows / Docker Localhost Limitation:** In local development (`LAN_BIND_IP=127.0.0.1`), Pi-hole observes `127.0.0.1` and Docker NAT gateway `172.18.0.1` rather than physical LAN client IPs. Configured shared IPs (`LANSHIELD_SHARED_DNS_CLIENT_IPS`) are excluded from per-device attribution so host/NAT traffic is never mistakenly attributed to an end device.

### `GET /api/v1/devices/{device_id}/queries`

**Query Parameters:**
- `limit` (integer, default `50`, range `1..200`)
- `offset` (integer, default `0`, minimum `0`)
- `from_ts` (optional ISO-8601 timezone-aware datetime; naive datetimes return `422`)
- `until_ts` (optional ISO-8601 timezone-aware datetime; `from_ts > until_ts` returns `422`)
- `domain` (optional domain filter string, max `253` chars)
- `status` (optional Pi-hole status filter string, max `40` chars)

**Pagination & Truncation Behavior:**
`DeviceActivityService` scans up to `10` non-shared IP ownership windows (`[first_seen_at, expires_at)`), pins Pi-hole's page-1 cursor per scan, filters strictly by `covers_timestamp()`, deduplicates across windows, sorts descending by `(timestamp, query_id)`, and applies `[offset : offset + limit]` globally **after** merging. When IP-window or query-scan caps (`2000` raw queries) are hit, `is_truncated: true` and `truncation_reason` are returned honestly.

**Response Example (`200 OK`):**
```json
{
  "device_id": "b1f2c3d4-0000-4000-8000-000000000001",
  "device_name": "Living Room Smart TV",
  "queries": [
    {
      "query_id": 42,
      "timestamp": "2026-11-30T09:30:00Z",
      "domain": "metrics.example.com",
      "query_type": "A",
      "status": "GRAVITY",
      "client_ip": "192.168.1.50",
      "client_name": "lgwebostv.lan",
      "reply_type": "NULL",
      "attribution_status": "attributed",
      "attribution_reason": "matched_ip_ownership_window",
      "matched_ip": "192.168.1.50",
      "device": {
        "id": "b1f2c3d4-0000-4000-8000-000000000001",
        "name": "Living Room Smart TV",
        "hostname": "lgwebostv.lan",
        "device_type": "smart_tv",
        "status": "active"
      },
      "candidate_device_ids": []
    }
  ],
  "total_records": 25,
  "limit": 50,
  "offset": 0,
  "scanned_ip_windows": 1,
  "total_ip_windows": 1,
  "is_truncated": false,
  "truncation_reason": null
}
```

### `GET /api/v1/devices/{device_id}/stats`

**Query Parameters:**
- `window_hours` (integer, default `24`, range `1..168`)

**Response Example (`200 OK`):**
```json
{
  "device_id": "b1f2c3d4-0000-4000-8000-000000000001",
  "device_name": "Living Room Smart TV",
  "window_hours": 24,
  "window_start": "2026-11-29T10:00:00Z",
  "window_end": "2026-11-30T10:00:00Z",
  "total_queries": 120,
  "blocked_queries": 30,
  "allowed_queries": 85,
  "other_queries": 5,
  "unique_queried_domains": 18,
  "last_activity_time": "2026-11-30T09:58:12Z",
  "block_percentage": 25.0,
  "scanned_ip_windows": 1,
  "total_ip_windows": 1,
  "max_queries_scanned_limit": 5000,
  "is_truncated": false,
  "truncation_reason": null
}
```

**Attribution Status Values (`attribution_status`):**
- `attributed` — Exactly one registered `DeviceIP` ownership interval matched at query time.
- `unregistered` — Unregistered IP, missing/malformed IP, missing timestamp, or outside `[first_seen_at, expires_at)`.
- `ambiguous` — Multiple overlapping device ownership intervals matched (`device: null`, `candidate_device_ids` populated).
- `infrastructure_shared` — Exact match in `LANSHIELD_SHARED_DNS_CLIENT_IPS` (e.g., `127.0.0.1`, `::1`, `172.18.0.1`).

**Activity Error Responses:**
- `401 Unauthorized` / `403 Forbidden` — Missing/invalid JWT or non-admin role.
- `404 Not Found` — Unknown `device_id`.
- `422 Unprocessable Entity` — Out-of-range parameters, naive datetimes, or `from_ts > until_ts`.
- `502 Bad Gateway` / `503 Service Unavailable` — Pi-hole authentication failure or unreachable engine.
- `500 Internal Server Error` — Sanitized unexpected service/database error (never leaks internal details).
