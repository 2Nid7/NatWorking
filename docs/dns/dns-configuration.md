# LANShield DNS Configuration Reference

> **Purpose:** Documents every Pi-hole setting in `docker-compose.yml` and `.env.example`, explains Pi-hole v6 API authentication, and shows how to avoid DNS conflicts.

---

## 1. Docker Compose Service Settings (`pihole`)

| Setting | Value / Variable | Explanation |
| :--- | :--- | :--- |
| `image` | `pihole/pihole:latest` | Official supported Pi-hole v6 multi-arch image containing Core, FTL DNS engine, and embedded web/REST server. |
| `container_name` | `lanshield-pihole` | Predictable container name matching `lanshield-postgres`. |
| `restart` | `unless-stopped` | Automatically restarts Pi-hole after crashes or host reboots unless explicitly stopped by the admin. |
| `TZ` | `${TZ:-UTC}` | Sets container timezone for accurate DNS query timestamps and log rotation. |
| `FTLCONF_webserver_api_password` | `${PIHOLE_API_PASSWORD}` | Pi-hole v6 environment variable (replaces legacy v5 `WEBPASSWORD`) that sets both Web UI and REST API login password from `.env`. |
| `FTLCONF_dns_upstreams` | `${PIHOLE_UPSTREAM_DNS:-9.9.9.9;1.1.1.1}` | Semicolon-delimited upstream DNS resolvers (replaces legacy `DNS1`/`DNS2`). Defaults to Quad9 (`9.9.9.9`) + Cloudflare (`1.1.1.1`). |
| `FTLCONF_dns_listeningMode` | `${PIHOLE_LISTENING_MODE:-ALL}` | Allows Pi-hole inside Docker bridge networking to accept forwarded container port traffic while host port bindings restrict external exposure. |
| `ports` (DNS) | `${LAN_BIND_IP:-127.0.0.1}:53:53/tcp` & `53/udp` | Publishes DNS on port `53` bound strictly to `LAN_BIND_IP` (never `0.0.0.0` by default). |
| `ports` (Admin) | `${LAN_BIND_IP:-127.0.0.1}:${PIHOLE_WEB_PORT:-8080}:80/tcp` | Exposes Pi-hole's embedded web UI/API on port `8080` (matching `PIHOLE_BASE_URL` in `.env`). |
| `volumes` | `lanshield_pihole_config:/etc/pihole` & `lanshield_pihole_dnsmasq:/etc/dnsmasq.d` | Persists `pihole.toml`, `gravity.db`, query logs (`pihole-FTL.db`), and custom dnsmasq rules across container rebuilds/restarts. |
| `healthcheck` | `dig +short +norecurse +retry=0 @127.0.0.1 pi.hole` | Confirms FTL is actively answering DNS queries every 30s. |

---

## 2. How Pi-hole v6 API Authentication Works

Unlike Pi-hole v5 (which used an unauthenticated or static query-token model on `admin/api.php`), **Pi-hole v6** uses session-based REST authentication built directly into `pihole-FTL`:

1. **Password Storage:** The admin/API password is configured via `FTLCONF_webserver_api_password` from `.env` (never hardcoded in source code).
2. **Obtaining a Session ID (`SID`):**
   - A client (such as FastAPI in upcoming Stage 2 steps) sends:
     `POST /api/auth` with JSON body `{"password": "<PIHOLE_API_PASSWORD>"}`.
   - Pi-hole returns a temporary **Session ID (`sid`)** and **CSRF token (`csrf`)** plus a validity window (`validity`, e.g., 300 seconds).
3. **Authenticated Requests:**
   - Subsequent requests pass `X-FTL-SID: <sid>` (and `X-FTL-CSRF: <csrf>` for state-changing requests) in HTTP headers.
4. **Why This Matters for LANShield:**
   - The React frontend **never** receives `PIHOLE_API_PASSWORD` or talks directly to Pi-hole. Only the FastAPI backend holds the credential in `.env` and manages sessions safely.

---

## 3. Avoiding Conflicts with Existing DNS Services

### On Linux (`systemd-resolved`)
Ubuntu and many Linux distributions run a local DNS stub listener on `127.0.0.53:53` (or port `53`), causing Docker to fail with `address already in use`:
- Either bind `LAN_BIND_IP` in `.env` specifically to your machine's LAN IP (e.g., `192.168.1.50`) rather than `127.0.0.1` if `127.0.0.53` is occupied, **or** disable the `systemd-resolved` stub listener (`DNSStubListener=no` in `/etc/systemd/resolved.conf`).

### On Windows
- Windows Internet Connection Sharing (`SharedAccess`) or Hyper-V/WSL NAT services sometimes bind UDP port `53` on specific interfaces. Binding `LAN_BIND_IP=127.0.0.1` avoids conflicts on most setups; if port `53` is taken, inspect what holds it before starting Pi-hole (see [troubleshooting.md](troubleshooting.md)).

### Avoiding Public DNS Exposure
- Keep `LAN_BIND_IP` set to `127.0.0.1` or a private LAN IP.
- On Linux hosts exposed to untrusted networks, block inbound WAN port `53` using `ufw` or `iptables`.
