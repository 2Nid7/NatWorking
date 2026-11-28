# LANShield — Device Management Architecture & Database Design

> **Stage 3 (Steps 9.1 & 9.2) Design & Implementation Reference**  
> **Purpose:** Documents findings from inspecting the existing LANShield database/DNS stack and explains the implemented PostgreSQL `Device` and `DeviceIP` models, relationships, IP history, MAC randomization handling, and Alembic migration process.

---

## 1. Existing Architecture Inspection Findings

### 1.1 Database & Migration Layer (Reused Infrastructure)
- **SQLAlchemy 2.0 Async Engine ([session.py](../../backend/app/db/session.py)):** Configured with `asyncpg`, `pool_pre_ping=True`, `Base(DeclarativeBase)`, and `get_db_session()`. Reused directly by `Device` and `DeviceIP`.
- **Alembic Migrations ([backend/alembic/](../../backend/alembic/)):** Wired to `settings.database_url` and `app.models` metadata. Migration `0002_create_devices` builds directly on `0001_users_audit`.
- **Audit Logging & Auth ([audit_repo.py](../../backend/app/repositories/audit_repo.py), [deps.py](../../backend/app/api/deps.py)):** Ready for Step 9.3/9.4 device endpoints.

### 1.2 Existing Network & Pi-hole Integration Findings
- **Live `GET /api/queries`:** Exposes `client.ip` (`127.0.0.1`, `172.18.0.1`) and optional `client.name`.
- **Live `GET /api/network/devices`:** Because `LAN_BIND_IP=127.0.0.1` and Pi-hole runs inside Docker bridge networking (`lanshield_internal`), live responses currently show only `127.0.0.1`, `172.18.0.1` (Docker gateway), and container veth interfaces.
- **Live `GET /api/clients` & `GET /api/groups`:** `clients` is `[]` and `groups` contains `Default` (`id: 0`).

---

## 2. Implemented Database Models (Step 9.2)

### 2.1 Why Two Tables (`devices` + `device_ips`)?
A physical device's **IP address is temporary**:
- **DHCP lease expiration:** Routers reassign IPv4 addresses dynamically over time.
- **Dual-stack IPv4 + IPv6:** One device can hold an IPv4 address *and* multiple temporary IPv6 privacy addresses simultaneously.
- **Never identify devices permanently by IP:** Every device has an immutable UUID primary key (`devices.id`), while `device_ips` tracks its active and historical IP addresses.

### 2.2 `Device` Model ([device.py](../../backend/app/models/device.py))
| Column | Type | Purpose |
| :--- | :--- | :--- |
| `id` | `UUID (PK)` | Permanent device identifier (independent of IP/DHCP changes). |
| `name` | `VARCHAR(120)` | Required human-friendly label (e.g., `"Living Room LG TV"`). |
| `hostname` | `VARCHAR(255), NULL` | Discovered network hostname when available. |
| `mac_address` | `VARCHAR(17), UNIQUE, NULL` | Normalized `aa:bb:cc:dd:ee:ff` MAC address; nullable when invisible across routed/loopback setups. |
| `is_randomized_mac` | `BOOLEAN` | Automatically set `true` if IEEE 802.3 Locally Administered bit (`0x02`) is set (iOS/Android/Windows MAC randomization). |
| `device_type` | `VARCHAR(40)` | Enum: `browser_pc`, `mobile`, `smart_tv`, `iot`, `router`, `gaming_console`, `other`, `unknown`. |
| `operating_system` | `VARCHAR(80), NULL` | Optional OS label. |
| `vendor` | `VARCHAR(120), NULL` | Optional hardware vendor name. |
| `registration_source` | `VARCHAR(40)` | Enum: `manual`, `pihole_network`, `dhcp_lease`, `router_api`, `linux_arp`. |
| `status` | `VARCHAR(24)` | Enum: `active`, `inactive`, `offline`, `archived`. |
| `filtering_mode` | `VARCHAR(32)` | Configuration metadata (`default`, `strict`, `bypass`, `custom`). *Not enforced against Pi-hole yet.* |
| `pihole_client_id` | `INTEGER, NULL` | Optional future link to Pi-hole `/api/clients`. |
| `notes` | `TEXT, NULL` | Admin notes. |
| `first_seen_at`, `last_seen_at` | `TIMESTAMPTZ` | Activity observation window. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | Record audit timestamps. |

### 2.3 `DeviceIP` Model & IP History ([device_ip.py](../../backend/app/models/device_ip.py))
| Column | Type | Purpose |
| :--- | :--- | :--- |
| `id` | `UUID (PK)` | Unique IP association row ID. |
| `device_id` | `UUID (FK -> devices.id)` | `ON DELETE CASCADE` removes IP rows automatically if the parent device is deleted. |
| `ip_address` | `INET` (PostgreSQL) | Stores both IPv4 and IPv6 addresses cleanly; validated via Python `ipaddress`. |
| `ip_version` | `SMALLINT` | `4` or `6` (auto-derived from `ip_address`). |
| `is_primary` | `BOOLEAN` | Marks the primary display IP for the device. |
| `is_active` | `BOOLEAN` | `true` for currently assigned IPs; `false` to preserve historical DHCP/IPv6 associations. |
| `source` | `VARCHAR(40)` | Origin (`manual`, `pihole_network`, `dhcp_lease`, `router_api`, `linux_arp`). |
| `first_seen_at`, `last_seen_at`, `expires_at` | `TIMESTAMPTZ` | Tracks lease lifetime and activity window. |

**Duplicate Active IP Protection:**
Instead of a global `UNIQUE(ip_address)` constraint (which would block keeping historical DHCP leases), `device_ips` defines a **PostgreSQL Partial Unique Index**:
```sql
CREATE UNIQUE INDEX uq_device_ips_active_ip ON device_ips (ip_address) WHERE is_active = true;
```
This guarantees two devices can **never** claim the same active IP simultaneously, while allowing expired/historical (`is_active = false`) IP rows to remain preserved for auditing.

### 2.4 Async SQLAlchemy Relationships
- `Device.ips` uses `relationship("DeviceIP", back_populates="device", cascade="all, delete-orphan", passive_deletes=True, lazy="selectin")`.
- `lazy="selectin"` eagerly loads IP rows in a single async `SELECT ... WHERE device_id IN (...)` query, avoiding `MissingGreenlet` errors in async FastAPI handlers.

### 2.5 MAC Randomization Considerations
- Implemented in [network_validators.py](../../backend/app/core/network_validators.py):
  - Accepts `:`, `-`, Cisco `.`, or bare 12-hex formats and normalizes to lowercase `aa:bb:cc:dd:ee:ff`.
  - Checks bit `0x02` of the first octet (`is_locally_administered_mac`). When true, `Device.is_randomized_mac` is automatically flagged `true` so LANShield never assumes a randomized mobile MAC is permanently tied to hardware.

---

## 3. Alembic Migration Process (`0002_create_devices`)

- Migration file: [0002_create_devices_tables.py](../../backend/alembic/versions/0002_create_devices_tables.py) (`revises = 0001_users_audit`).
- Upgrade: `alembic upgrade head` creates `devices`, `device_ips`, `CHECK` constraints, foreign key `ON DELETE CASCADE`, and partial unique index `uq_device_ips_active_ip`.
- Rollback: `alembic downgrade 0001_users_audit` drops all indexes and both tables cleanly without affecting `users` or `audit_logs`.

---

## 4. Planned REST API Endpoints (`/api/v1/devices`, Upcoming Step 9.3/9.4)

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/v1/devices` | Register a device manually |
| `GET` | `/api/v1/devices` | Paginated device listing with filters |
| `GET` | `/api/v1/devices/search` | Search by name, hostname, MAC, or IPv4/IPv6 |
| `GET` | `/api/v1/devices/{device_id}` | Retrieve single device with linked IPs |
| `PATCH` | `/api/v1/devices/{device_id}` | Update device metadata, IPs, status, or `filtering_mode` |
| `DELETE` | `/api/v1/devices/{device_id}` | Delete device (cascades `device_ips`) |
| `GET` | `/api/v1/devices/{device_id}/activity` | Query Pi-hole DNS logs filtered by device IP(s) |
