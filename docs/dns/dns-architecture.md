# LANShield DNS Architecture

> **Purpose:** Explains how Pi-hole processes DNS queries inside LANShield, how it stays decoupled from the FastAPI/PostgreSQL control plane, and how Docker networking affects DNS visibility.

---

## 1. Two-Plane Separation

LANShield keeps **DNS resolution (Data Plane)** strictly separate from **Dashboard & Policy Management (Control Plane)**:

```text
  LAN Client Device (Phone / Browser / Smart TV / IoT)
          │
          │  DNS Query (UDP/TCP Port 53)
          ▼
  ┌──────────────────────────────────────────────────────────┐
  │  lanshield-pihole Container (Pi-hole v6 FTL Engine)      │
  │                                                          │
  │  1. Client & Group lookup                                │
  │  2. Allowlist check (exact -> regex)                     │
  │  3. Custom Denylist & Gravity Blocklist check            │
  │  4. Local DNS Cache check                                │
  └───────────────┬──────────────────────────┬───────────────┘
                  │ Blocked                  │ Allowed (Cache Miss)
                  ▼                          ▼
        Returns 0.0.0.0            Forwards to Upstream DNS
        (Connection prevented)     (e.g., 9.9.9.9;1.1.1.1)
```

- **Why keep this separate?** Even if `lanshield-postgres` or the FastAPI backend is restarted or stopped for upgrades, **Pi-hole continues resolving DNS queries for your network uninterrupted**.
- **Future FastAPI integration (upcoming step):** FastAPI will talk to Pi-hole exclusively via Pi-hole v6's REST API (`http://pihole:80/api/...` inside Docker or `PIHOLE_BASE_URL` locally), never by editing Pi-hole SQLite files directly.

---

## 2. How Pi-hole Handles a DNS Request (Step by Step)

1. A device asks: *"What is the IP address for `metrics.example-ads.com`?"* over UDP (or TCP for large responses) port `53`.
2. **Pi-hole FTL (`pihole-FTL`)** receives the packet and identifies the client's group policy.
3. **Allowlist evaluation:** If the domain matches an allowlist rule for that device's group, Pi-hole proceeds to resolution immediately.
4. **Denylist & Gravity evaluation:** If the domain matches a custom denylist or compiled Gravity adlist, Pi-hole immediately returns `0.0.0.0` (IPv4) or `::` (IPv6) with a short TTL. The client's connection attempt to the ad/tracker server fails instantly without transferring ad payloads.
5. **Cache & Upstream forwarding:** If allowed and not cached in RAM, FTL forwards the lookup to `FTLCONF_dns_upstreams` (`9.9.9.9;1.1.1.1`), caches the response for its TTL, and returns the IP to the device.

---

## 3. Host & Docker Networking Requirements

### Development / Local Bridge Mode (Current `docker-compose.yml`)
- `pihole` runs on the `lanshield_internal` bridge network and publishes ports `53/tcp`, `53/udp`, and `8080:80/tcp` bound to `${LAN_BIND_IP:-127.0.0.1}`.
- **Trade-off of Bridge Mode:** Docker's NAT rewrites incoming LAN source IPs so Pi-hole may see queries as coming from the Docker bridge gateway IP (`172.x.x.1`) instead of each individual Smart TV or phone.

### Production Linux LAN Mode (Future Multi-Device Attribution)
When deploying on a Linux server for per-device policies across a whole home/office LAN:
- **Option A (`network_mode: host`):** Pi-hole binds directly to the Linux host's network interfaces, seeing real client IPv4, IPv6, and MAC addresses via ARP/NDP (requires freeing port `53` on the host first).
- **Option B (`macvlan` network):** Gives `lanshield-pihole` its own dedicated IP and MAC on your physical LAN without sharing the host's network stack.

### Security Boundary: Never Expose Port 53 to the Internet
- Allowing inbound port `53` from the public internet creates an **Open DNS Resolver**, which attackers exploit for DNS Amplification DDoS attacks.
- Always keep `LAN_BIND_IP` set to `127.0.0.1` or a private RFC1918 LAN IP (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`), and never forward port `53` on your router/firewall.
