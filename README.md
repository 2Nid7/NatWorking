# LANShield

**LANShield** is a centralized, network-wide DNS filtering management system built to block identifiable advertising and tracking domains across connected LAN devices (websites/browsers, Smart TVs, mobile apps, and IoT devices) while transparently documenting DNS filtering limitations for OTT streaming platforms.

> **Current Stage:** Stage 3, Step 9.4 — Device Management REST API (`/api/v1/devices/*`) implemented on top of `DeviceService` with admin JWT authorization, PostgreSQL IP history, and audit logging.

---

## Project Structure

```text
NatWorking/
├── backend/
│   ├── app/
│   │   ├── api/v1/              # Versioned FastAPI routers (`/api/v1/health`)
│   │   ├── core/                # Pydantic settings & `.env` configuration loader
│   │   ├── db/                  # Async SQLAlchemy engine, session factory, DB health check
│   │   ├── integrations/pihole/ # Prepared Pi-hole adapter boundary (active in Phase 3)
│   │   ├── schemas/             # Pydantic request/response contracts
│   │   └── main.py              # FastAPI ASGI application entry point
│   ├── tests/                   # Pytest automated test suite
│   ├── pytest.ini
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/                 # Typed `fetch` API client & endpoint helpers
│   │   ├── components/          # Reusable UI components (`StatusCard`)
│   │   ├── pages/               # Route views (`LandingPage`)
│   │   ├── types/               # TypeScript interfaces matching backend schemas
│   │   ├── __tests__/           # Vitest + React Testing Library tests
│   │   ├── App.tsx              # React Router setup
│   │   └── main.tsx             # Application mount point
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts
├── docs/                        # Architecture, DB, API, Security & Roadmap docs
├── scripts/                     # Cross-platform dev & test runner scripts
├── docker-compose.yml           # PostgreSQL 16 service definition
├── .env.example                 # Safe environment variable template
└── GEMINI.md                    # Permanent engineering & learning guidelines
```

---

## Architecture Documentation

- [System Architecture](docs/architecture.md)
- [Requirements & DNS Limitations](docs/requirements.md)
- [Technology Stack](docs/technology-stack.md)
- [Database Design](docs/database-design.md)
- [API Design](docs/api-design.md)
- [Security Plan](docs/security-plan.md)
- [Development Roadmap](docs/development-roadmap.md)
- [Pi-hole Setup Guide](docs/dns/pihole-setup.md)
- [DNS Architecture](docs/dns/dns-architecture.md)
- [DNS Configuration Reference](docs/dns/dns-configuration.md)
- [DNS Troubleshooting](docs/dns/troubleshooting.md)
- [Pi-hole API Integration](docs/dns/pihole-api-integration.md)
- [DNS API Reference](docs/dns/dns-api-reference.md)
- [Step 7 Verification Report](docs/dns/verification-report.md)
- [Device Management Design](docs/devices/device-management-design.md)
- [Device Discovery Strategy](docs/devices/device-discovery-strategy.md)
- [Device Repository & Service Layer](docs/devices/repository-and-service-layer.md)
- [Device API Reference](docs/devices/device-api-reference.md)

---

## Installation Instructions

### Prerequisites
- **Python 3.10+**
- **Node.js 20+** and **npm**
- **Docker & Docker Compose** (for running PostgreSQL in a container)

### 1. Configure Environment Variables
Copy `.env.example` to `.env` and update the placeholder passwords before running services:

```bash
cp .env.example .env
```

*(Never commit `.env` to GitHub.)*

### 2. Start PostgreSQL and Pi-hole via Docker Compose
```bash
docker compose up -d postgres pihole
```

Verify the containers are healthy:
```bash
docker compose ps
```

See [Pi-hole Setup Guide](docs/dns/pihole-setup.md) for DNS verification commands and Admin UI access (`http://127.0.0.1:8080/admin`).

### 3. Set Up the Backend Virtual Environment & Run Database Migrations
**Windows (PowerShell):**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
```

**Linux / macOS:**
```bash
cd backend
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
./.venv/bin/alembic upgrade head
```

On first backend startup, LANShield automatically seeds the initial admin user using `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD` from `.env`.

### 4. Install Frontend Dependencies
```bash
cd frontend
npm install
```

---

## Development Instructions

### Start the Backend API (`http://127.0.0.1:8000`)
- **Windows:** `.\scripts\dev-backend.ps1`
- **Linux/macOS:** `./scripts/dev-backend.sh`
- Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`
- Health check endpoint: `GET http://127.0.0.1:8000/api/v1/health`

### Start the Frontend Dashboard (`http://localhost:5173`)
- **Windows:** `.\scripts\dev-frontend.ps1`
- **Linux/macOS:** `./scripts/dev-frontend.sh`

Vite proxies `/api/*` requests automatically to `http://127.0.0.1:8000`.

### Run Automated Tests
- **Windows:** `.\scripts\run-tests.ps1`
- **Linux/macOS:** `./scripts/run-tests.sh`
