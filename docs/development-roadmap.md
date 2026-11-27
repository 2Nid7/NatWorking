# LANShield — Incremental Development Roadmap

> **Document Purpose:** Breaks the implementation of LANShield into small, independently testable, beginner-friendly phases aligned with the GitHub and incremental development rules in `GEMINI.md`.

---

## Development Philosophy

- **Incremental delivery:** Every phase produces a working, testable slice of the system.
- **Test before commit:** Every backend service/endpoint gets `pytest` unit/integration tests; every frontend feature gets `vitest` tests; Git diffs are reviewed before every commit and push.
- **No premature complexity:** Start with the core DNS + Auth + Dashboard loop, then add policies, live logs, analytics rollups, and the OTT Compatibility Lab.

---

## Phase 1: Project Foundation & Docker Skeleton
**Goal:** Establish repository structure, `.gitignore`, `.env.example`, Docker Compose skeleton, and health checks.
- **Tasks:**
  1. Initialize clean repository structure (`backend/`, `frontend/`, `docker/`, `.env.example`, `.gitignore`).
  2. Set up Docker Compose services (`db`, `pihole`, `backend`, `frontend/nginx`) with internal networks and healthchecks.
  3. Bootstrap minimal FastAPI app with `/api/v1/health` and Pydantic settings loader.
  4. Bootstrap minimal React + Vite + TypeScript app confirming API health connectivity.
- **Verification:** `docker compose up` starts all containers cleanly; `/api/v1/health` returns `200 OK`; tests pass.

---

## Phase 2: Database Layer & User Authentication Module
**Goal:** Secure the control plane before adding any DNS management controls.
- **Tasks:**
  1. Configure SQLAlchemy 2.0 async engine + Alembic migrations for PostgreSQL.
  2. Implement `users` and `audit_logs` tables and initial admin seed script (reading credentials from `.env`).
  3. Implement Argon2id password hashing + JWT access/refresh authentication (`/api/v1/auth/*`).
  4. Build React `Login` page, `AuthContext`, and protected routing layout (`AppShell`).
- **Verification:** `pytest` auth tests (valid login, invalid login, protected route rejection, token refresh); `vitest` login flow test.

---

## Phase 3: Pi-hole Integration Adapter & DNS Filtering Management
**Goal:** Connect FastAPI cleanly to Pi-hole's supported REST API.
- **Tasks:**
  1. Build `DNSProvider` abstract base class and `PiholeV6Adapter` (using `httpx`, session token caching, auto-reauth, timeouts).
  2. Implement `/api/v1/dns/status`, `/api/v1/dns/toggle` (enable/pause), and `/api/v1/dns/gravity/refresh`.
  3. Build Dashboard status bar & global DNS control widget in React.
- **Verification:** Mocked `httpx` unit tests for `PiholeV6Adapter` edge cases (401 retry, timeout) + live integration test against Pi-hole container.

---

## Phase 4: Blocklist & Allowlist Management Modules
**Goal:** Enable managing adlists and custom exact/regex allow/deny rules.
- **Tasks:**
  1. Create PostgreSQL migrations & repositories for `blocklists` and `domain_rules`.
  2. Implement `/api/v1/blocklists` and `/api/v1/rules` endpoints syncing directly with Pi-hole `/api/lists` and `/api/domains`.
  3. Add SSRF-safe URL validation and regex validation.
  4. Build React Blocklists page (categorized lists + Gravity update button) and Allowlist/Denylist page.
- **Verification:** Backend tests for rule validation, Pi-hole sync, and CRUD; frontend component tests.

---

## Phase 5: Device Discovery & Device-Specific Policy Modules
**Goal:** Identify LAN devices (IPv4/IPv6/MAC) and assign tailored filtering profiles.
- **Tasks:**
  1. Create `policy_groups`, `devices`, `device_ips`, `group_blocklists`, and `group_domain_rules` tables.
  2. Implement background `DeviceSyncWorker` polling Pi-hole `/api/network/devices` and `/api/clients`, deduplicating dual-stack IPs by MAC.
  3. Implement `/api/v1/devices` and `/api/v1/policies` endpoints.
  4. Build React Devices page (friendly naming, device type badges, policy selector) and Policies page.
- **Verification:** Unit tests for IPv4+IPv6 deduplication logic, policy-to-group sync, and UI device table rendering.

---

## Phase 6: DNS Activity Monitoring & Dashboard Analytics Modules
**Goal:** Give real-time visibility and compact privacy-conscious historical trends.
- **Tasks:**
  1. Implement `/api/v1/activity/queries` enriching Pi-hole live query logs with PostgreSQL friendly device names, plus 1-click Allow/Block buttons.
  2. Implement `analytics_hourly` table and periodic `AnalyticsAggregatorWorker`.
  3. Implement `/api/v1/analytics/overview`, `/timeseries`, and `/top`.
  4. Build React Live Activity Feed and Dashboard Analytics Charts (`recharts`).
- **Verification:** Tests for hourly aggregation math, query enrichment, and filter pagination.

---

## Phase 7: OTT Compatibility Research Module & Security Hardening
**Goal:** Document and manage streaming/Smart TV compatibility safely and finalize production hardening.
- **Tasks:**
  1. Create `ott_compatibility_notes` table and seed initial research profiles for YouTube, Amazon Prime Video, JioHotstar, and major Smart TVs.
  2. Implement `/api/v1/ott-research` endpoints including 1-click "Apply Safe Allowlist" to prevent accidental stream breakage.
  3. Build React **OTT Compatibility Lab** page explaining DNS limitations (SSAI, same-domain ads, DoH) visually for users.
  4. Complete security audit: Nginx HTTPS setup, CORS tightening, rate limiting, UFW firewall & IPv6 setup documentation.
- **Verification:** End-to-end smoke test across all 9 modules, full test suite pass, clean Linux Docker deployment checklist.
