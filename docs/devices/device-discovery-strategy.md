# LANShield — Device Discovery Strategy & Current Limitations

> **Stage 3 (Step 9.1) Design Document**  
> **Purpose:** Explains how LANShield discovers and identifies devices cleanly, honestly distinguishes what works in the current `127.0.0.1` Docker setup vs. future LAN/Linux deployments, and handles real-world networking edge cases.

---

## 1. Current Capabilities vs. Future Capabilities (Honest Scope)

| Discovery Source | Current Status (`LAN_BIND_IP=127.0.0.1` on Windows) | Future Status (Linux Host / `macvlan` LAN Deployment) |
| :--- | :--- | :--- |
| **Manual Registration (`POST /api/v1/devices`)** | **Fully Supported (Next Step).** Admins can register devices with name, type, OS, MAC, IPv4/IPv6, and filtering mode. | **Always Supported** as the authoritative override layer. |
| **Pi-hole `/api/network/devices` & `/api/queries`** | **Loopback/Bridge Only.** Live inspection confirmed Pi-hole currently sees only `127.0.0.1` (`localhost`), `172.18.0.1` (Docker bridge gateway), and internal Docker container IPs. Physical LAN devices cannot be auto-discovered here without changing host networking. | **Active LAN Discovery.** When deployed on Linux with `network_mode: host` or `macvlan`, Pi-hole sees real client IPv4, IPv6, and Layer-2 MAC addresses directly. |
| **DHCP Lease Reader (e.g., `dnsmasq` / Pi-hole DHCP)** | **Not Active** (LANShield does not run DHCP on the Windows dev host). | **Supported Adapter** if Pi-hole/dnsmasq serves DHCP or a local lease file is mounted read-only. |
| **Router Integrations (Optional Read-Only)** | **Not Active** (LANShield never modifies physical routers automatically). | **Optional Future Plugin** (e.g., read-only ARP/DHCP polling from OpenWrt/UniFi/MikroTik APIs). |
| **Linux Network Discovery (`ip neigh` / ARP / NDP)** | **Not Applicable on Windows Bridge.** | **Supported Adapter** on Linux hosts to correlate IPv4 ARP and IPv6 Neighbor Discovery (NDP) entries to MAC addresses. |

---

## 2. Extensible Discovery Architecture (`DeviceDiscoveryProvider`)

To avoid coupling LANShield to one discovery mechanism, device discovery will sit behind a Python interface similar to `DNSProvider`:

```text
                    +-------------------------------+
                    |    DeviceDiscoveryService     |
                    |  (Deduplicates & merges into  |
                    |   PostgreSQL devices/ips)     |
                    +---------------+---------------+
                                    |
        +---------------------------+---------------------------+
        |                           |                           |
        v                           v                           v
+---------------+         +-------------------+       +-------------------+
| Manual Source |         | PiholeNetworkSync |       | Future Adapters   |
| (REST POST)   |         | (/api/network/    |       | - Linux ARP/NDP   |
|               |         |  devices)         |       | - DHCP Lease File |
+---------------+         +-------------------+       | - Router Read API |
                                                      +-------------------+
```

### Merge & Deduplication Rules
When a discovery adapter reports `(ip_address, mac_address, hostname, last_seen)`:
1. **Match by MAC first (when valid & non-zero):** Ignore `00:00:00:00:00:00` (loopback). If an existing `devices` row has that MAC, attach/refresh `ip_address` in `device_ips` and update `last_seen_at`.
2. **Match by IP second (when MAC is unavailable):** If an active `device_ips` row matches `ip_address`, update `last_seen_at` on both `device_ips` and its parent `devices` row.
3. **Create a new `devices` record only if neither matches:** Assign a placeholder friendly name (e.g., `hostname` or `"Discovered Device (<ip>)"`) with `status='active'` and `registration_source` set to the adapter name.

---

## 3. Handling Real-World Network Edge Cases

### 3.1 DHCP Lease Changes (Dynamic IPv4 Turnover)
- If a laptop gets a new DHCP IP (`192.168.1.55` instead of `192.168.1.20`):
  - Matching by **MAC address** keeps the laptop linked to the **exact same `device_id`** (preserving its friendly name, OS, and filtering policy!).
  - The old `device_ips` entry can be marked `is_primary=false` or reassigned if another device later leases `192.168.1.20`.

### 3.2 IPv6 Temporary & Privacy Addresses
- Dual-stack phones and PCs frequently rotate temporary IPv6 privacy addresses (RFC 8981) while keeping one stable IPv4 or Link-Local (`fe80::`) address.
- Because `device_ips` supports a 1-to-many relationship with `ip_version` (`4` or `6`), multiple IPv6 addresses map to one logical device cleanly, and stale IPv6 rows older than a retention threshold (e.g., 7 days unseen) can be pruned automatically.

### 3.3 MAC Address Randomization (iOS / Android / Windows)
- Modern mobile OSes use **Private Wi-Fi Addresses** (locally administered MAC addresses where the second hex digit is `2`, `6`, `a`, or `e`, e.g., `x2:xx:...`).
- **On a single home Wi-Fi SSID:** iOS and Android normally keep the *same* randomized MAC for that SSID, so MAC-based identification still works reliably unless the user forgets/rejoins the network or enables rotating addresses.
- **How LANShield handles it:**
  - Automatically flags locally administered MACs with `is_randomized_mac = true` so the admin knows why a vendor OUI lookup returned empty.
  - Never blocks device registration if MAC is unknown (`mac_address` is nullable).
  - Plans a future "Merge Duplicate Devices" UI action if a phone rotates its MAC and appears as a new ungrouped entry.
