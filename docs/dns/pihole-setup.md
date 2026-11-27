# Pi-hole DNS Filtering Setup Guide

> **Purpose:** Explains how to configure, start, verify, and safely access the Pi-hole container added to LANShield in Stage 2 (Step 6).

---

## 1. Prerequisites

1. **Docker & Docker Compose** installed on your Linux or Windows (Docker Desktop) host.
2. **Port `53` (UDP/TCP) free** on the chosen `LAN_BIND_IP` interface.
   - On Linux hosts (Ubuntu/Debian), `systemd-resolved` often occupies `127.0.0.53:53` or `0.0.0.0:53`. See [troubleshooting.md](troubleshooting.md) before starting if port `53` is busy.
3. **Local `.env` configured** from `.env.example` (never commit `.env` to GitHub).

---

## 2. Environment Configuration

Copy `.env.example` to `.env` if you haven't already, and set strong passwords:

```bash
cp .env.example .env
```

Key Pi-hole variables in `.env`:

- `PIHOLE_API_PASSWORD` — Sets the Pi-hole Web Admin & v6 REST API password via `FTLCONF_webserver_api_password`.
- `PIHOLE_UPSTREAM_DNS` — Semicolon-separated upstream DNS servers (default: `9.9.9.9;1.1.1.1` for Quad9 + Cloudflare).
- `LAN_BIND_IP` — Network IP where port `53` and the Pi-hole Admin UI bind. Defaults to `127.0.0.1` (localhost-only for safe development). Set to your server's private LAN IP (e.g., `192.168.1.50`) only when ready to serve LAN devices.
- `PIHOLE_WEB_PORT` — Host port mapped to Pi-hole's internal port `80` (default: `8080`, preventing conflicts with future reverse-proxy ports `80`/`443`).

---

## 3. Starting Pi-hole Alongside Existing Services

Start both PostgreSQL and Pi-hole containers:

```bash
docker compose up -d postgres pihole
```

Watch startup logs and confirm both containers become `(healthy)`:

```bash
docker compose ps
docker compose logs -f pihole
```

---

## 4. Accessing the Pi-hole Web Administration Interface

1. Open your browser and visit:
   - `http://127.0.0.1:8080/admin` (or `http://<LAN_BIND_IP>:8080/admin` on your private LAN).
2. Log in using the password set in `PIHOLE_API_PASSWORD` inside `.env`.
3. **Important Pi-hole v6 Behavior:** Any setting configured via `FTLCONF_*` environment variables in `docker-compose.yml` is treated as read-only in the Pi-hole UI so Docker remains the single source of truth.

---

## 5. Verification Checklist (Run After Starting Containers)

Run these commands on your host after `docker compose up -d pihole`:

1. **Verify container healthcheck:**
   ```bash
   docker inspect --format='{{.State.Health.Status}}' lanshield-pihole
   # Expected: healthy
   ```
2. **Verify legitimate domain resolution:**
   ```bash
   dig @127.0.0.1 example.com +short
   # Expected: valid public IPv4 address(es)
   ```
3. **Verify blocked domain behavior:**
   Add a test domain or check a domain present in Pi-hole's default Gravity list (for example, `doubleclick.net` or a domain added via the Pi-hole Admin UI):
   ```bash
   dig @127.0.0.1 doubleclick.net +short
   # Expected: 0.0.0.0 (when blocked by Pi-hole's NULL blocking mode)
   ```
4. **Verify persistence across container restarts:**
   Add a custom allow/deny rule in the Pi-hole Admin UI, restart the container, and verify the rule remains:
   ```bash
   docker compose restart pihole
   docker compose exec pihole pihole -q doubleclick.net
   ```

---

## 6. Router Safety Notice

LANShield **never modifies your physical router automatically**. Once you have verified Pi-hole locally, you may manually configure a single test device (phone or laptop) to use `<LAN_BIND_IP>` as its DNS server before deciding whether to configure your router's LAN DHCP DNS settings manually.
