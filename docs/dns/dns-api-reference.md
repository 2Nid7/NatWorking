# LANShield DNS API Reference (`/api/v1/dns/*`)

> **Authentication Requirement:** Every `/api/v1/dns/*` endpoint requires a valid administrator Bearer JWT (`Authorization: Bearer <access_token>`) obtained from `POST /api/v1/auth/login`. Unauthenticated requests return `401 Unauthorized`.

---

## Endpoints Summary

| Method | Path | Purpose | Success Code |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/dns/health` | Checks Pi-hole API reachability & auth (`connected` / `unreachable`) | `200 OK` |
| `GET` | `/api/v1/dns/status` | Blocking state (`enabled`/`disabled`, `timer_seconds`) + summary metrics | `200 OK` |
| `GET` | `/api/v1/dns/stats` | Detailed query stats (`total`, `blocked`, `allowed`, `forwarded`, `cached`) | `200 OK` |
| `GET` | `/api/v1/dns/queries` | Paginated recent DNS queries (`limit`, `offset`, `domain`, `status`, optional `include_attribution=false`) | `200 OK` |
| `POST` | `/api/v1/dns/enable` | Enables DNS blocking + records `dns.enable` audit log | `200 OK` |
| `POST` | `/api/v1/dns/disable` | Disables/pauses DNS blocking (optional `duration_seconds`) + audit log | `200 OK` |
| `POST` | `/api/v1/dns/toggle` | Unified toggle endpoint (`enabled`, optional `duration_seconds`) | `200 OK` |
| `POST` | `/api/v1/dns/gravity/refresh` | Triggers Pi-hole Gravity blocklist update + audit log | `200 OK` |
| `GET` | `/api/v1/dns/domains/block` | Lists exact deny rules in Pi-hole | `200 OK` |
| `POST` | `/api/v1/dns/domains/block` | Adds an exact deny rule (`domain`, optional `comment`) + audit log | `201 Created` |
| `DELETE` | `/api/v1/dns/domains/block/{domain}` | Removes an exact deny rule (`404` if not found) + audit log | `204 No Content` |
| `GET` | `/api/v1/dns/domains/allow` | Lists exact allowlist rules in Pi-hole | `200 OK` |
| `POST` | `/api/v1/dns/domains/allow` | Adds an exact allowlist rule (`domain`, optional `comment`) + audit log | `201 Created` |
| `DELETE` | `/api/v1/dns/domains/allow/{domain}` | Removes an exact allowlist rule (`404` if not found) + audit log | `204 No Content` |

---

## Example Requests & Responses

### 1. `GET /api/v1/dns/stats`
```json
{
  "total_queries": 70,
  "blocked_queries": 12,
  "allowed_queries": 58,
  "forwarded_queries": 27,
  "cached_queries": 31,
  "percent_blocked": 17.14,
  "unique_domains": 15,
  "domains_being_blocked": 81677,
  "active_clients": 2,
  "blocking_enabled": true
}
```

### 2. `GET /api/v1/dns/queries?limit=2&offset=0`
Default (`include_attribution=false`, backward-compatible legacy contract):
```json
{
  "queries": [
    {
      "query_id": 69,
      "timestamp": "2026-11-28T16:33:08.166025+00:00",
      "domain": "example.com",
      "query_type": "A",
      "status": "FORWARDED",
      "client_ip": "127.0.0.1",
      "client_name": "localhost",
      "reply_type": "IP"
    }
  ],
  "total_records": 70,
  "filtered_records": 70,
  "limit": 2,
  "offset": 0
}
```

With optional attribution (`GET /api/v1/dns/queries?limit=2&offset=0&include_attribution=true`):
```json
{
  "queries": [
    {
      "query_id": 69,
      "timestamp": "2026-11-28T16:33:08.166025+00:00",
      "domain": "example.com",
      "query_type": "A",
      "status": "FORWARDED",
      "client_ip": "127.0.0.1",
      "client_name": "localhost",
      "reply_type": "IP",
      "attribution_status": "infrastructure_shared",
      "attribution_reason": "shared_infrastructure_ip",
      "matched_ip": "127.0.0.1",
      "device": null,
      "candidate_device_ids": []
    }
  ],
  "total_records": 70,
  "filtered_records": 70,
  "limit": 2,
  "offset": 0
}
```
> **Note:** Attribution enrichment preserves all original query fields (`device` is nullable). Unregistered clients remain `unregistered`, overlapping historical IP owners return `ambiguous` with `candidate_device_ids`, and configured shared loopback/Docker NAT IPs (`127.0.0.1`, `::1`, `172.18.0.1`) return `infrastructure_shared` in the current Windows/Docker localhost setup.

### 3. `POST /api/v1/dns/disable`
Request (optional body for timed pause, 10–86400s):
```json
{
  "duration_seconds": 300
}
```

### 4. `POST /api/v1/dns/domains/block`
Request:
```json
{
  "domain": "adtest.lanshield.test",
  "comment": "Controlled test block"
}
```
Response (`201 Created`):
```json
{
  "domain": "adtest.lanshield.test",
  "rule_type": "deny",
  "kind": "exact",
  "comment": "Controlled test block",
  "enabled": true
}
```

---

## Pi-hole v6 Adapter Query Capabilities (`PiholeV6Adapter.get_recent_queries`)

> Note: `GET /api/v1/dns/queries` supports optional `include_attribution=false|true` in addition to `limit`, `offset`, `domain`, and `status`. Beneath it, `DNSProvider.get_recent_queries` / `PiholeV6Adapter` (Step 9.5.1) also supports `client_ip`, `from_ts`, `until_ts`, and `cursor` used by `/api/v1/devices/{device_id}/queries` and `/stats`:

| Adapter Argument | Forwarded Pi-hole Param | Notes |
| :--- | :--- | :--- |
| `limit` | `length` | Maximum query entries requested (default `50`). |
| `offset` | `start` | Offset-based row index (default `0`). |
| `domain` | `domain` | Optional exact/filtered domain query parameter. |
| `status` | `status` | Optional Pi-hole status filter (e.g., `FORWARDED`, `GRAVITY`). |
| `client_ip` | `client_ip` | Optional client IPv4/IPv6 filter (whitespace trimmed). |
| `from_ts` | `from` | Optional inclusive start time; must be timezone-aware (normalized to UTC Unix seconds; naive `datetime` raises `ValueError`). |
| `until_ts` | `until` | Optional inclusive end time; must be timezone-aware (normalized to UTC Unix seconds; naive `datetime` raises `ValueError`). |
| `cursor` | `cursor` | Optional integer cursor ID for stable pagination. |

`DNSQueryPage` returns `queries`, `total_records`, `filtered_records`, plus optional `cursor` (`Optional[int]`) and `earliest_timestamp` (`Optional[datetime]` in UTC).

---

## Error Responses

- `401 Unauthorized` — Missing, expired, or invalid JWT access token.
- `403 Forbidden` — Authenticated user lacks administrator role.
- `422 Unprocessable Entity` — Invalid domain format or out-of-range query/timer parameters.
- `404 Not Found` — Deleting a domain rule that does not exist in Pi-hole.
- `502 Bad Gateway` — Pi-hole rejected backend credentials or returned an unexpected API error.
- `503 Service Unavailable` — Pi-hole container/API is unreachable.
- `500 Internal Server Error` — Sanitized error if optional attribution or audit persistence fails unexpectedly.
