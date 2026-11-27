# LANShield — Technology Stack & Rationale

> **Document Purpose:** Explains every technology, framework, and library chosen for LANShield, **why** it was selected, and **how** it fits into the overall architecture (written in beginner-friendly terms).

---

## 1. Stack Overview

| Layer | Technology | Role in LANShield |
| :--- | :--- | :--- |
| **DNS Filtering Engine** | **Pi-hole (v6)** | Handles real-time DNS resolution, blocklist compilation (Gravity), per-group rules, and local caching. |
| **Backend Language** | **Python 3.12+** | Clean, readable backend language ideal for API services, network utilities, and automation. |
| **Backend Framework** | **FastAPI** | High-performance async REST API framework with automatic OpenAPI docs and Pydantic validation. |
| **ORM & Migrations** | **SQLAlchemy 2.0 (async) + Alembic** | Maps Python classes to PostgreSQL tables safely and manages versioned database schema changes. |
| **HTTP Client** | **HTTPX** | Async Python HTTP client used by FastAPI to talk to Pi-hole's REST API cleanly with timeouts and retries. |
| **Database** | **PostgreSQL 16** | Stores users, device metadata, policy mappings, OTT compatibility research notes, audit logs, and aggregated analytics. |
| **Frontend Framework** | **React 18 + TypeScript** | Component-based web dashboard with compile-time type safety to catch bugs early. |
| **Frontend Build Tool** | **Vite** | Fast development server and optimized production bundler for React + TypeScript. |
| **Data Fetching & UI** | **TanStack Query (React Query) + Tailwind CSS** | Manages server state, caching, and polling cleanly; Tailwind provides consistent utility-first styling. |
| **Reverse Proxy** | **Nginx** | Serves the built React static files and proxies `/api/*` requests to FastAPI on a single origin. |
| **Containerization** | **Docker & Docker Compose (Linux)** | Packages every service cleanly with isolated networks, health checks, and persistent volumes. |

---

## 2. Detailed Explanation (Why Each Choice Was Made)

### 2.1 Why Pi-hole Instead of Building Our Own DNS Server?
- **DNS is deceptively hard:** A DNS server must handle UDP/TCP packet parsing, DNSSEC, caching TTLs, concurrent queries from dozens of devices, IPv4 (`A`) and IPv6 (`AAAA`) records, CNAME chasing, and malformed packets without ever crashing.
- **Pi-hole (`pihole-FTL` / `dnsmasq`)** is already battle-tested across millions of home and lab networks.
- **Supported API integration:** Pi-hole v6 ships with a built-in, structured REST API (`/api/...`) supporting session authentication, group/client/domain/adlist management, blocking toggles, and query logs.
- **Architectural boundary:** By wrapping Pi-hole behind an adapter class in FastAPI, LANShield gets enterprise-grade DNS performance immediately while keeping the option to swap or add another DNS engine (like AdGuard Home or Unbound) in the future.

### 2.2 Why Python + FastAPI for the Backend?
- **Beginner-friendly & readable:** Python syntax is easy to understand, comment, and maintain.
- **Automatic validation (Pydantic):** FastAPI validates incoming JSON payloads automatically (e.g., verifying an IP address or domain format) and rejects bad requests with clear error messages before your business logic even runs.
- **Async I/O (`async/await`):** Talking to Pi-hole's API and PostgreSQL happens over the network; FastAPI's async model handles concurrent dashboard requests efficiently without blocking.
- **Interactive API documentation:** FastAPI auto-generates Swagger UI (`/docs`), making testing and learning every endpoint effortless.

### 2.3 Why PostgreSQL Alongside Pi-hole?
- Pi-hole stores its own internal configuration and short-term DNS query database in local SQLite (`pihole-FTL.db` and `gravity.db`).
- However, Pi-hole's SQLite files are **internal to the DNS engine** and lack user accounts, RBAC, rich device metadata (manufacturer, OS, room/location, custom policies), OTT compatibility research notes, audit trails, and long-term aggregated analytics.
- **PostgreSQL** acts as LANShield's **Control Plane database**, giving us strict relational integrity, indexing, JSONB flexibility (for OTT notes or metadata), and safe concurrent writes from the FastAPI backend.

### 2.4 Why React + TypeScript for the Frontend?
- **React** breaks the dashboard into reusable UI components (e.g., `DeviceTable`, `BlocklistCard`, `QueryLogRow`, `StatSummary`).
- **TypeScript** ensures the shape of data received from FastAPI matches what the UI expects. If the backend renames a field, TypeScript flags every place in the UI that needs updating before the app even runs.

### 2.5 Why Docker Compose on Linux?
- **Consistency:** "It works on my machine" disappears when PostgreSQL, FastAPI, Nginx/React, and Pi-hole run in defined containers.
- **Linux networking advantages:** Pi-hole needs clean access to port `53` (UDP/TCP) and accurate client source IP addresses (not masked behind Docker NAT where every device looks like `172.17.0.1`). Linux Docker supports `macvlan` or `host` networking cleanly, which is essential for per-device DNS visibility.

---

## 3. Libraries & Tooling Plan (Preview for Implementation Phase)

### Backend (`Python`)
- `fastapi` — Web API framework
- `uvicorn` — ASGI web server that runs FastAPI
- `pydantic` & `pydantic-settings` — Schema validation & loading `.env` variables safely
- `sqlalchemy` + `asyncpg` — Async PostgreSQL driver and ORM
- `alembic` — Database schema migrations
- `httpx` — Async HTTP client for Pi-hole REST API calls
- `pwdlib[argon2]` (or `passlib[argon2]`) — Industry-standard password hashing (Argon2id)
- `pyjwt` — Creating and verifying signed JWT authentication tokens
- `pytest` + `pytest-asyncio` — Automated unit and integration testing

### Frontend (`TypeScript`)
- `react`, `react-dom` — Core UI library
- `react-router-dom` — Multi-page navigation (Dashboard, Devices, Blocklists, Logs, OTT Lab, Settings)
- `@tanstack/react-query` — Data fetching, caching, background refresh
- `axios` (or typed `fetch` wrapper) — Centralized HTTP client with JWT attachment & refresh handling
- `recharts` — Clean, responsive charts for DNS traffic & block percentages
- `lucide-react` — Crisp, lightweight icons
- `vitest` + `@testing-library/react` — Frontend unit and component tests
