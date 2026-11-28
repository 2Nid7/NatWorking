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
