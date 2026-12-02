# LANShield — API Communication Design

> **Document Purpose:** Defines the REST API contracts between the React frontend and FastAPI backend, explains how FastAPI talks to Pi-hole via supported APIs, and establishes consistent error handling, pagination, and authentication patterns.

---

## 1. Communication Principles

1. **Single Gateway Pattern:** The React frontend **only** communicates with FastAPI (`/api/v1/...`). It never connects directly to PostgreSQL or Pi-hole's internal API.
2. **Adapter Boundary:** FastAPI wraps all Pi-hole calls inside an integration adapter (`PiholeV6Adapter`). Business services talk to a clean interface (`DNSProvider`), never directly to raw Pi-hole URLs.
3. **Standard JSON Envelope & HTTP Status Codes:**
   - `200 OK` / `201 Created` / `204 No Content` for successful operations.
   - `400 Bad Request` / `422 Unprocessable Entity` for invalid inputs (e.g., malformed domain or IP).
   - `401 Unauthorized` for missing/expired JWT tokens.
   - `403 Forbidden` for insufficient permissions.
   - `502 Bad Gateway` / `503 Service Unavailable` when Pi-hole is temporarily unreachable (with clear user-friendly diagnostics).

Standard Error Payload:
```json
{
  "error": {
    "code": "PIHOLE_UNREACHABLE",
    "message": "Unable to reach the DNS engine. Local DNS filtering may still be running, check container health.",
    "details": {}
  }
}
```

---

## 2. Backend <-> Pi-hole Integration Contract

LANShield uses **Pi-hole v6's supported native REST API** (never scraping HTML pages or hacking internal SQLite files directly):

| LANShield Action | Pi-hole v6 REST API Endpoint | Notes |
| :--- | :--- | :--- |
| Authenticate Session | `POST /api/auth` | Exchanges `PIHOLE_APP_PASSWORD` (from `.env`) for a short-lived `sid` + `csrf` token, cached in memory and refreshed automatically on `401`. |
| Check DNS Blocking Status | `GET /api/dns/blocking` | Reads active/disabled state and remaining pause timer. |
| Toggle / Pause Filtering | `POST /api/dns/blocking` | Sends `{ "blocking": false, "timer": 300 }` to pause for 5 mins. |
| Sync Groups (Policies) | `GET/POST/PUT/DELETE /api/groups` | Keeps `policy_groups` in sync with Pi-hole groups. |
| Sync Blocklists (Adlists) | `GET/POST/PUT/DELETE /api/lists` | Manages subscribed blocklists and group assignments. |
| Update Gravity | `POST /api/action/gravity` | Triggers Pi-hole to download and compile enabled blocklists. |
| Manage Allow/Deny Rules | `GET/POST/DELETE /api/domains/{type}/{kind}` | Manages `allow`/`deny` and `exact`/`regex` rules per group. |
| Discover LAN Devices | `GET /api/network/devices` & `/api/clients` | Retrieves seen IPv4/IPv6/MAC devices and client group mappings. |
| Fetch Live Query Logs | `GET /api/queries` | Supports pagination (`length`, `from`, `until`), client, domain, and status filters. |
| Fetch Summary Stats | `GET /api/stats/summary`, `/api/stats/top_domains`, `/api/stats/top_clients` | Powers dashboard KPIs and periodic PostgreSQL hourly rollups. |

---

## 3. LANShield REST API Endpoints (`/api/v1`)

### 3.1 Health & Authentication (`/auth`, `/health`)
| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Returns API, PostgreSQL, and Pi-hole connectivity status (no sensitive data). |
| `POST` | `/api/v1/auth/login` | Public (Rate-limited) | Verifies username/password (Argon2id), returns access token + sets `HttpOnly` refresh cookie. |
| `POST` | `/api/v1/auth/refresh` | Refresh Cookie | Issues a fresh short-lived JWT access token. |
| `POST` | `/api/v1/auth/logout` | Authenticated | Clears refresh cookie and invalidates session. |
| `GET` | `/api/v1/auth/me` | Authenticated | Returns current user profile and role. |
| `PUT` | `/api/v1/auth/password` | Authenticated | Changes admin password after verifying current password. |

### 3.2 DNS Filtering Management (`/dns`)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/dns/status` | Returns Pi-hole blocking state (`enabled`, `paused_until`, `gravity_last_updated`). |
| `POST` | `/api/v1/dns/toggle` | Body: `{ "enabled": false, "duration_seconds": 300 }`. Enables or temporarily pauses filtering. |
| `POST` | `/api/v1/dns/gravity/refresh` | Triggers Pi-hole Gravity rebuild asynchronously and logs audit event. |

### 3.3 Blocklist Management (`/blocklists`)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/blocklists` | Lists configured blocklists with category, `ott_safe_rating`, and assigned policy groups. |
| `POST` | `/api/v1/blocklists` | Adds a validated HTTPS blocklist URL, stores in PostgreSQL, and registers in Pi-hole. |
| `PATCH` | `/api/v1/blocklists/{id}` | Enables/disables list, updates category, or changes assigned policy groups. |
| `DELETE` | `/api/v1/blocklists/{id}` | Removes blocklist from both Pi-hole and PostgreSQL. |

### 3.4 Allowlist & Custom Domain Rules (`/rules`)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/rules?rule_type=allow` | Paginated list of exact/regex allow or deny rules with comments and group links. |
| `POST` | `/api/v1/rules` | Creates a rule (`domain`, `rule_type`, `match_type`, `group_ids`, `comment`) and syncs to Pi-hole. |
| `PATCH` | `/api/v1/rules/{id}` | Toggles enabled state, edits comment, or updates group bindings. |
| `DELETE` | `/api/v1/rules/{id}` | Deletes rule from Pi-hole and PostgreSQL. |

### 3.5 Devices & Device-Specific Policies (`/devices`, `/policies`)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/devices` | Lists discovered devices, IPv4/IPv6 addresses, friendly name, type, and active policy. |
| `POST` | `/api/v1/devices/sync` | Triggers immediate device discovery sync from Pi-hole network tables. |
| `PATCH` | `/api/v1/devices/{id}` | Updates friendly name, `device_type` (`smart_tv`, `iot`, `mobile`, `browser_pc`), or `policy_group_id`. |
| `GET` | `/api/v1/policies` | Lists all policy groups (`Default`, `Strict IoT`, `OTT Safe`, etc.) with device counts. |
| `POST` | `/api/v1/policies` | Creates a new policy group in PostgreSQL and Pi-hole. |
| `PATCH` | `/api/v1/policies/{id}` | Renames policy or updates strictness/enabled status. |
| `DELETE` | `/api/v1/policies/{id}` | Deletes custom policy (reassigning affected devices back to `Default`). |

### 3.6 DNS Activity Monitoring & Dashboard Analytics (`/activity`, `/analytics`)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/activity/queries` | Live query feed proxied from Pi-hole with filters (`device_id`, `status`, `domain_search`, `limit`, `offset`), enriched with PostgreSQL friendly device names. |
| `GET` | `/api/v1/analytics/overview` | Returns KPIs (`total_queries`, `blocked_queries`, `block_percentage`, `active_devices`) for `24h`, `7d`, or `30d`. |
| `GET` | `/api/v1/analytics/timeseries` | Returns hourly/daily data points from `analytics_hourly` for Recharts graphs. |
| `GET` | `/api/v1/analytics/top` | Returns top blocked domains and top active/blocked devices. |

### 3.7 OTT Compatibility Research (`/ott-research`)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/ott-research` | Lists compatibility profiles (YouTube, Amazon Prime Video, JioHotstar, Smart TVs). |
| `POST` | `/api/v1/ott-research` | Adds a new documented compatibility finding or test result. |
| `PATCH` | `/api/v1/ott-research/{id}` | Updates safe/breaking domain lists or test summary. |
| `POST` | `/api/v1/ott-research/{id}/apply-safe-allowlist` | One-click helper to apply known `breaking_domains` to a selected policy's allowlist so playback doesn't break. |

---

## 4. Windows Network & Port 53 Preflight Diagnostics (`GET /api/v1/network/diagnostics`, Task W1)

> **Authentication & Read-Only Safety:** Requires administrator JWT authentication (`require_admin`, returning `401 Unauthorized` without token and `403 Forbidden` for non-admin roles). Performs strictly read-only inspection without changing Windows services, firewall rules, registry entries, NIC settings, or router settings, and does not create `audit_logs` rows.

### Response Schema (`NetworkDiagnosticsResponse`)
- `platform` (`win32`, `linux`, etc.) & `platform_status` (`supported_windows`, `unsupported_platform`, `inspection_error`)
- `adapters` (`List[NetworkAdapterInfo]`):
  - `adapter_name`, `adapter_description`, `adapter_type` (`wifi`, `ethernet`, `loopback`, `virtual`, `other`), `connection_status` (`up`, `disconnected`, `unknown`)
  - `ipv4_addresses`, `ipv6_addresses`
  - Boolean classifications: `is_loopback`, `is_virtual`, `has_apipa_ipv4`, `has_ipv6_link_local`, `is_eligible_lan_candidate`
- `candidate_lan_ipv4_addresses` & `recommended_lan_ipv4`
- `port_53_diagnostics` (`List[PortDiagnosticInfo]`): separate `udp` and `tcp` port `53` checks with `status` (`available`, `occupied`, `conflict`, `unknown`), `local_address`, `is_wildcard`, `affects_candidate_lan_ips`, optional `process_id`, `process_name`, and `detail`
- `shared_access_status` (`running`, `stopped`, `start_pending`, `stop_pending`, `paused`, `not_installed`, `unknown`)
- `warnings`, `remediation_steps`, `checked_at` (UTC)

### Adapter Classifications & Port 53 Rules
- Physical `wifi` / `ethernet` candidacy is determined from Windows hardware metadata (`HardwareInterface`, `Virtual`, `NdisPhysicalMedium`, driver description), **never** solely from adapter name (`"Wi-Fi"`).
- IPv4 APIPA (`169.254.0.0/16`) is flagged via `has_apipa_ipv4=true` and excluded from `candidate_lan_ipv4_addresses`, whereas dual-stack IPv6 link-local (`fe80::/10`) is tracked separately via `has_ipv6_link_local=true` and does not disqualify a healthy LAN IPv4 adapter.
- Wildcard listeners (`0.0.0.0`, `::`) or listeners on an eligible LAN IPv4 report `status: "conflict"`. Non-candidate listeners (e.g., `127.0.0.1` only) report `status: "occupied"`.
- If PowerShell / CIM permissions are denied, timed out, or missing, port 53 reports `status: "unknown"` (never falsely claiming `"available"`).

### Warning States & Limitations
- Warns clearly when `SharedAccess` (Windows Mobile Hotspot / ICS) is `running`, when UDP/TCP port 53 has conflicts or `unknown` probe states, or when no physical active LAN IPv4 candidate exists.
- On Linux/Docker containers (`platform != "win32"`), returns `platform_status: "unsupported_platform"` with `unknown` port/service states and does not crash.
- Process names for privileged/SYSTEM processes (`OwningProcess`) may be `null` when inspected without elevated Windows privileges.
