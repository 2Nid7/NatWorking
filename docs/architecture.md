# LANShield — Complete System Architecture

> **Document Purpose:** Defines all 10 architectural views and all 9 functional modules of LANShield in clear, beginner-friendly language, showing how every piece communicates and why key engineering decisions were made.

---

## 1. Overall System Architecture

LANShield is designed around a strict **two-plane architecture**:

1. **The DNS Data Plane (Fast & Always-On):**
   - Devices on your LAN send DNS queries directly to **Pi-hole** (Port `53`).
   - Pi-hole checks its compiled blocklists/allowlists and per-device group rules, then either blocks the domain (`0.0.0.0` / `NXDOMAIN`) or forwards allowed queries to an encrypted upstream resolver (e.g., local Unbound or Cloudflare/Quad9 over DoT/DoH).
   - **Why separate this?** Even if you restart the FastAPI backend, upgrade the React UI, or take PostgreSQL offline for maintenance, **every device in your home/office keeps working seamlessly**.

2. **The Management Control Plane (Smart & User-Friendly):**
   - The administrator opens the **React + TypeScript** web dashboard.
   - **Nginx** serves the dashboard and routes `/api/*` requests to **FastAPI**.
   - **FastAPI** authenticates the user, enforces business logic, stores rich state in **PostgreSQL**, and communicates with **Pi-hole** exclusively through Pi-hole's supported REST API.

```
                      LAN DEVICES (Data Plane - Port 53)
  +-----------+   +-----------+   +-----------+   +-----------+
  |  Browser  |   |  Mobile   |   | Smart TV  |   |IoT Device |
  +-----+-----+   +-----+-----+   +-----+-----+   +-----+-----+
        |               |               |               |
        +-------+-------+-------+-------+---------------+
                |  DNS Queries (UDP/TCP 53, IPv4 & IPv6)
                v
        +---------------+       Allowed Queries      +------------------+
        |    Pi-hole    | -------------------------> | Upstream DNS     |
        | (FTL Engine)  |                            | (Quad9 / Unbound)|
        +-------+-------+                            +------------------+
                ^
                | Supported Pi-hole REST API (Control Plane)
                | (Sync policies, rules, stats, query logs)
        +-------+-------+       SQL (asyncpg)        +------------------+
        |    FastAPI    | <------------------------> |   PostgreSQL     |
        |   (Backend)   |                            |   (Database)     |
        +-------+-------+                            +------------------+
                ^
                | REST JSON over HTTPS (/api/v1/*)
        +-------+-------+
        |     Nginx     | <--- Serves static React bundle
        +-------+-------+
                ^
                | HTTPS (Admin LAN only)
        +-------+-------+
        |  Admin Browser|
        | (React + TS)  |
        +---------------+
```

---

## 2. Frontend Architecture

The frontend is a Single-Page Application (SPA) built with **React + TypeScript**, organized by feature rather than dumping everything into one folder:

```text
frontend/src/
├── api/            # Typed API client functions & interceptors (auth headers, error handling)
├── components/     # Reusable UI elements (DataTable, StatusBadge, Modal, ConfirmDialog)
├── context/        # Global AuthContext (current logged-in user, login/logout actions)
├── hooks/          # Custom React Query hooks (useDevices, useBlocklists, useAnalytics)
├── layouts/        # AppShell (Sidebar navigation, TopBar with Pi-hole status pill)
├── pages/          # Route-level views (Dashboard, Devices, Blocklists, Allowlist, Activity, OttLab, Login)
├── types/          # Shared TypeScript interfaces matching FastAPI Pydantic schemas
└── utils/          # Formatting helpers (relative time, IP/domain validators)
```

**Key Architectural Decisions:**
- **Server State vs UI State:** Server data (devices, stats, blocklists) is managed by **TanStack Query**, which automatically handles loading spinners, caching, and periodic polling (e.g., refreshing live query logs every 5–10 seconds). Local UI state (modal open/closed, search input) stays in React `useState`.
- **Route Protection:** A `<ProtectedRoute>` wrapper checks `AuthContext`. Unauthenticated visitors are redirected to `/login`.

---

## 3. Backend Architecture

The FastAPI backend uses a **clean 4-layer modular architecture** so business logic never gets tangled with HTTP routing or Pi-hole API details:

```text
backend/app/
├── api/v1/             # HTTP Layer: FastAPI routers, request validation, dependency injection
├── core/               # Config (.env settings), JWT security, password hashing, logging setup
├── models/             # SQLAlchemy ORM models (PostgreSQL tables)
├── schemas/            # Pydantic DTOs (Request/Response contracts)
├── repositories/       # Database access functions (CRUD queries against PostgreSQL)
├── services/           # Business logic (policy orchestration, sync logic, analytics aggregation)
├── integrations/       # External adapters (PiholeClient wrapping Pi-hole v6 REST API)
└── workers/            # Background asyncio tasks (periodic device sync & analytics rollups)
```

**How a Request Flows (Example: Assigning a Device to "Strict IoT" Policy):**
1. **API Router (`api/v1/policies.py`):** Validates JWT token and checks Pydantic input (`device_id`, `policy_id`).
2. **Service (`services/policy_service.py`):** Looks up the device and policy group in PostgreSQL via Repositories.
3. **Integration Adapter (`integrations/pihole_client.py`):** Calls Pi-hole's REST API to ensure the client exists in Pi-hole and assigns it to the matching Pi-hole Group ID.
4. **Repository (`repositories/device_repo.py`):** Saves the updated policy assignment in PostgreSQL and records an audit log entry.
5. **Response:** Returns clean JSON (`200 OK`) to React.

---

## 4. DNS Filtering Architecture

### How Pi-hole Performs Filtering
1. **Gravity Database:** Pi-hole downloads text blocklists (hosts files / Adblock-style domain lists), deduplicates them, and indexes them inside `gravity.db`.
2. **Group-Based Policy Engine:** Pi-hole supports **Groups** (e.g., `Default`, `Strict_IoT`, `Relaxed_Work`). Blocklists (adlists), exact/regex allowlists, and clients (devices) are linked to groups.
3. **Query Evaluation Order:**
   - When a query arrives on Port `53`, Pi-hole identifies the requesting device (by IPv4/IPv6 or MAC/ARP) and finds its assigned Group(s).
   - **Step 1:** Check Group's **Allowlist** (exact match -> regex match). If matched, allow immediately.
   - **Step 2:** Check Group's **Custom Denylist** (exact -> regex). If matched, block.
   - **Step 3:** Check Group's subscribed **Adlists (Gravity)**. If matched, block.
   - **Step 4:** Check local cache; if missing, forward to Upstream DNS (e.g., Unbound or Quad9).

### Upstream DNS Strategy
- **Option A (Recommended Privacy):** Local **Unbound** recursive DNS container (talks directly to Root DNS servers without trusting a third-party provider like Google/Cloudflare).
- **Option B (Simpler Start):** Encrypted Upstream (Quad9 `9.9.9.9` or Cloudflare `1.1.1.1` via DNS-over-TLS / DNS-over-HTTPS inside Pi-hole/cloudflared).

### Handling IPv4, IPv6 & Encrypted DNS Bypasses
- **IPv4 & IPv6:** Pi-hole is configured to listen on both IPv4 and IPv6 addresses. The architecture assumes the user manually configures their router's DHCP (IPv4) and RDNSS/DHCPv6 (IPv6) to hand out LANShield's IP — **LANShield never modifies the physical router automatically**.
- **Encrypted DNS Bypasses:**
  - Browsers like Firefox respect the `use-application-dns.net` **canary domain** (returning `NXDOMAIN` tells Firefox to fall back to LAN DNS). LANShield will include an optional "Canary DoH Fallback" toggle in DNS settings.
  - Hardcoded DoH/DoT or hardcoded `8.8.8.8` traffic on Smart TVs/IoT cannot be stopped by DNS alone; LANShield documents manual router firewall rules (blocking outbound port `853` and port `53` except from LANShield) in the UI guidance.

---

## 5. Device Discovery Architecture

Identifying devices accurately on a modern home network has subtle edge cases:

1. **Discovery Source:**
   - Pi-hole maintains a `network` table and `clients` view (via `/api/network/devices` and `/api/clients`) populated from incoming DNS queries and local ARP/Neighbor Discovery tables (NDP for IPv6).
   - LANShield's **Device Sync Worker** periodically queries Pi-hole's network/device API and upserts discovered devices into PostgreSQL.
2. **Matching IPv4 and IPv6 to One Device:**
   - A single phone often has one IPv4 address (`192.168.1.45`) and multiple temporary IPv6 addresses (`2001:db8::...`, `fe80::...`).
   - Whenever Pi-hole sees a MAC address (possible when Pi-hole shares the L2 broadcast domain via `host` or `macvlan` networking), LANShield groups all IPs sharing that MAC under **one logical Device record**.
3. **Handling Randomized MAC Addresses:**
   - Modern iOS and Android devices enable **Private Wi-Fi Address** (MAC randomization) per SSID, or occasionally rotate MACs.
   - LANShield handles this gracefully: on a single home Wi-Fi SSID, iOS/Android normally keep the *same* randomized MAC per network, so labeling works. If a device rotates MACs, LANShield flags "New ungrouped device detected" in the UI so the admin can merge or assign it quickly, and falls back to Subnet/IP identification if L2 MAC visibility isn't available.

---

## 6. Database Architecture (Summary)

PostgreSQL holds the **Control Plane state**, keeping it cleanly decoupled from Pi-hole's internal SQLite files:
- **Core Entities:** `users`, `devices`, `device_ips`, `policy_groups`, `blocklists`, `domain_rules` (allowlist/denylist), `ott_compatibility_notes`, `analytics_hourly`, and `audit_logs`.
- **Data Minimization:** Full raw DNS query logs stay inside Pi-hole (with short retention, e.g., 24–72 hours). PostgreSQL stores only **aggregated hourly/daily counts** and **top-N summaries** for long-term charts, avoiding bloat and unnecessary sensitive browsing history storage.
*(See [database-design.md](file:///c:/Users/tirup/Desktop/NatWorking/docs/database-design.md) for the complete ERD and table schemas.)*

---

## 7. Authentication Architecture

- **Admin-Only Protection:** Every API route under `/api/v1/*` (except `/api/v1/auth/login` and `/api/v1/health`) requires a valid **JWT Access Token** signed with a strong secret from `.env`.
- **Password Security:** Passwords hashed using **Argon2id** (resistant to GPU cracking).
- **Token Flow:**
  - Short-lived Access Token (15–30 minutes) + Refresh Token stored in an `HttpOnly`, `SameSite=Lax` cookie (preventing JavaScript/XSS theft).
- **Backend-to-Pi-hole Auth:** Pi-hole's own admin password / app-password lives **only** in the backend `.env`. The frontend never talks to Pi-hole directly and never sees Pi-hole credentials.
*(See [security-plan.md](file:///c:/Users/tirup/Desktop/NatWorking/docs/security-plan.md) for full details.)*

---

## 8. API Communication Architecture

- **Frontend <-> Backend:** JSON over HTTP/HTTPS (`REST`) via Nginx reverse proxy (`/api/v1/...`). Versioned endpoints (`/v1/`) ensure future upgrades don't break existing clients.
- **Backend <-> Pi-hole:** Uses an **Adapter Pattern** (`DNSProviderInterface` -> `PiholeV6Adapter`).
  - `PiholeV6Adapter` authenticates to Pi-hole's `/api/auth` endpoint, caches the Session ID (`SID`), automatically re-authenticates on `401`, and maps Pi-hole JSON responses into clean Python dataclasses/Pydantic models.
  - **Scalability benefit:** If LANShield ever supports multiple Pi-hole nodes (Primary + Secondary DNS) or another DNS engine, only the adapter layer changes.
*(See [api-design.md](file:///c:/Users/tirup/Desktop/NatWorking/docs/api-design.md) for endpoints and schemas.)*

---

## 9. Logging and Analytics Architecture

Two distinct logging pipelines keep operations clean and privacy-safe:

1. **Application & Audit Logs (FastAPI -> Stdout + PostgreSQL):**
   - **Operational Logs:** Structured JSON logs to stdout (collected by Docker logs) tracking API errors, Pi-hole sync failures, and startup health.
   - **Audit Logs (PostgreSQL):** Records *who* changed *what* policy, blocklist, or rule and *when* (critical for security and troubleshooting).

2. **DNS Query Analytics Pipeline (Pi-hole -> Worker -> PostgreSQL):**
   - **Live Query Stream:** When the admin opens the **DNS Activity Monitoring** page, FastAPI fetches recent queries directly from Pi-hole's `/api/queries` endpoint with filters (device IP, status, domain search).
   - **Historical Analytics:** Every 5–15 minutes, a lightweight background worker pulls summary stats and top-N counts from Pi-hole and stores time-bucketed aggregates in PostgreSQL (`analytics_hourly`), powering fast 7-day / 30-day charts without keeping months of individual domain lookups per user.

---

## 10. Docker Deployment Architecture (Linux)

LANShield deploys as 4 coordinated containers managed by `docker-compose.yml`:

```text
+-------------------------------------------------------------------+
| Linux Host Machine                                                |
|                                                                   |
|  [LAN] ---> Port 53 (TCP/UDP) ---> +---------------------------+  |
|             (macvlan or host net)  | pihole (Pi-hole v6)       |  |
|                                    +-------------+-------------+  |
|                                                  | Internal API   |
|  +-----------------------+                       v                |
|  | nginx + frontend      |  /api/v1/*   +--------+------------+   |
|  | (React static + proxy)| -----------> | backend (FastAPI)   |   |
|  | Port 80 / 443 (LAN)   |              +--------+------------+   |
|  +-----------------------+                       |                |
|                                                  v                |
|                                         +--------+------------+   |
|                                         | db (PostgreSQL 16)  |   |
|                                         | (Internal network)  |   |
|                                         +---------------------+   |
+-------------------------------------------------------------------+
```

**Critical Networking Consideration (Docker on Linux):**
- In standard Docker `bridge` mode, Docker rewrites source IP addresses using NAT—so Pi-hole thinks **every** query came from `172.18.0.1` (the Docker gateway), destroying device discovery!
- **Solution:** On Linux, either:
  1. Run `pihole` on a **`macvlan` Docker network** (gives Pi-hole its own real IP on the LAN, e.g., `192.168.1.50`, preserving real device IPs and MAC addresses and IPv6 NDP!), with a small host-shim or secondary bridge so `backend` can reach `pihole`'s API; **OR**
  2. Use `network_mode: host` for `pihole` (simpler on single-purpose Linux servers like a Raspberry Pi or Ubuntu VM, ensuring port 53 binds directly to the LAN interface while `systemd-resolved` stub listener on port 53 is disabled).
- PostgreSQL (`5432`) and FastAPI (`8000`) stay strictly on an **internal Docker bridge network**—never exposed directly to the LAN or internet.

---

## 11. System Modules Definition

| # | Module Name | Responsibilities | Key Interactions |
| :--- | :--- | :--- | :--- |
| **1** | **DNS Filtering Management** | View Pi-hole FTL health, cache metrics, global blocking toggle, and timed pause (e.g., disable blocking for 5 mins). | FastAPI -> `PiholeAdapter` -> Pi-hole `/api/dns/blocking` & `/api/info/*`. |
| **2** | **Blocklist Management** | Manage curated adlists by category (Ads, Trackers, Smart TV, Telemetry), enable/disable lists, trigger Pi-hole Gravity rebuilds. | PostgreSQL (`blocklists`) <-> FastAPI <-> Pi-hole `/api/lists` & `/api/action/gravity`. |
| **3** | **Allowlist Management** | Add/remove exact or regex allow/deny rules (e.g., unblock a broken shopping link or block a specific smart TV telemetry domain) per group or globally. | PostgreSQL (`domain_rules`) <-> FastAPI <-> Pi-hole `/api/domains`. |
| **4** | **Device Management** | Sync discovered devices from Pi-hole, link IPv4/IPv6/MAC addresses, assign friendly names, icons, and device types (`Smart TV`, `Mobile`, `IoT`, `PC`). | Background sync worker + FastAPI <-> Pi-hole `/api/network/devices` & `/api/clients` + PostgreSQL (`devices`). |
| **5** | **Device-Specific Policies** | Define policy profiles (e.g., *Strict IoT*, *Standard Family*, *Minimal Filtering*) and assign devices and lists to each policy group. | PostgreSQL (`policy_groups`) <-> FastAPI <-> Pi-hole `/api/groups`. |
| **6** | **DNS Activity Monitoring** | Live/recent DNS query viewer with filtering by device, status (allowed/blocked/cached), and domain, plus 1-click "Allow" or "Block" actions. | React polling -> FastAPI -> Pi-hole `/api/queries` (enriched with friendly device names from PostgreSQL). |
| **7** | **Dashboard Analytics** | Overview KPIs (Total Queries, Blocked %, Active Devices), hourly/daily trend charts, Top Blocked Domains, Top Blocked Clients. | React charts -> FastAPI -> PostgreSQL (`analytics_hourly`) + Pi-hole `/api/stats/summary`. |
| **8** | **User Authentication** | Admin login, JWT access/refresh lifecycle, Argon2id password verification, password rotation, and route-level authorization guards. | React `AuthContext` -> FastAPI `/api/v1/auth/*` -> PostgreSQL (`users`). |
| **9** | **OTT Compatibility Research** | Built-in research hub documenting YouTube, Prime Video, JioHotstar, and Smart TV ad behavior, explaining SSAI/same-domain limits, tracking broken playback reports, and offering safe tested blocklist presets. | React OTT Lab -> FastAPI -> PostgreSQL (`ott_compatibility_notes`). |
