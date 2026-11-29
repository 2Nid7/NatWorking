# LANShield — DeviceActivityService Architecture & Attribution Guide

> **Stage 3 (Step 9.5.3) Documentation**  
> **Purpose:** Explains how `DeviceActivityService` links Pi-hole DNS queries to registered LAN devices safely, merges multi-IP logs, computes retention-bounded statistics, and avoids false attribution in local Docker/localhost setups.

---

## 1. Why DNS Queries Are Matched Using Both IP and Timestamp

A Pi-hole DNS query entry (`DNSQueryRecord`) identifies its caller primarily by `client_ip` and `timestamp`. Matching solely on a device's *current* active IP breaks historical accuracy because home and office routers reuse IP addresses:

- Yesterday, **Device A** held `192.168.10.20` via DHCP.
- Last night, Device A disconnected and its IP was deactivated.
- Today, **Device B** leased `192.168.10.20`.

If attribution checked only `is_active = True`, yesterday's DNS traffic from Device A would be falsely blamed on Device B. `DeviceActivityService` therefore resolves every `(client_ip, query.timestamp)` pair against **all active and historical `DeviceIP` rows** loaded in one batch PostgreSQL query via `DeviceRepository.get_ip_associations_for_ips()`.

---

## 2. How Historical IP Ownership Works (`[first_seen_at, expires_at)`)

Every `DeviceIP` row defines a UTC ownership window enforced by `DeviceIP.covers_timestamp(query_time)` with **zero grace-period tolerance**:

- **Active association (`is_active = True`):** `first_seen_at <= query_time` and (`expires_at IS NULL` or `query_time < expires_at`).
- **Inactive association (`is_active = False`):** `first_seen_at <= query_time` and `query_time < expires_at` (with `last_seen_at` only as a conservative bounded fallback if a legacy row had `NULL expires_at`).

Because the start is inclusive (`<=`) and the end is exclusive (`<`), an IP handoff at timestamp `T` (`Device A` deactivated at `T` -> `Device B` activated at `T`) matches **only Device B** at instant `T`, never both devices.

---

## 3. Attribution Statuses (`AttributionStatus`)

Every enriched `AttributedDNSQuery` preserves all original Pi-hole query fields (`query_id`, `timestamp`, `domain`, `query_type`, `status`, `client_ip`, `client_name`, `reply_type`) and adds explicit attribution metadata:

| Status | Meaning | `device` Field |
| :--- | :--- | :--- |
| `attributed` | Exactly one registered device owned `client_ip` at `query.timestamp`. | `AttributedDeviceSummary` populated |
| `unregistered` | Unknown IP, missing/malformed `client_ip`, missing `timestamp`, or query fell outside any ownership window. | `None` |
| `ambiguous` | Multiple distinct devices had overlapping ownership windows at `query.timestamp`. Service never guesses silently; `candidate_device_ids` lists all matching device UUIDs. | `None` |
| `infrastructure_shared` | Exact match against configured shared infrastructure IPs (`LANSHIELD_SHARED_DNS_CLIENT_IPS`), such as loopback or a Docker NAT gateway. | `None` |

---

## 4. Infrastructure & Shared NAT Handling (`LANSHIELD_SHARED_DNS_CLIENT_IPS`)

Configured via `.env` / `Settings.LANSHIELD_SHARED_DNS_CLIENT_IPS` (default `127.0.0.1,::1,172.18.0.1`):
- Entries are normalized via `normalize_and_validate_ip()` (so `0:0:0:0:0:0:0:1` matches `::1` cleanly).
- Only **exact IP matches** classify as `infrastructure_shared` — unknown RFC 1918 private IPs (such as `192.168.1.99` or `10.0.0.55`) stay `unregistered` so newly connected LAN devices remain visible for onboarding.
- Shared infrastructure checks run **before** device matching so loopback or Docker NAT gateway traffic is never attributed to an end device by default.

---

## 5. Multi-IP Merging, Cursor Stability & Pagination Limits

A single device can own an IPv4 address, one or more IPv6 addresses, and rotated historical IPs. `DeviceActivityService.get_device_queries()` handles this cleanly:

1. Loads all non-shared `DeviceIP` windows for `device_id` intersecting `[from_ts, until_ts]`, sorted newest/active first.
2. Scans at most `max_ip_windows` (default `10`) windows via `PiholeV6Adapter.get_recent_queries(client_ip=..., from_ts=..., until_ts=..., cursor=..., limit=..., offset=...)`.
3. Pins `cursor` from page 1 of each window scan so new incoming Pi-hole queries cannot shift offsets mid-scan.
4. Filters returned rows strictly with `DeviceIP.covers_timestamp()` (eliminating boundary skew), deduplicates across pages/windows by `query_id` (or tuple fallback), and merges globally descending by `(timestamp, query_id)`.
5. Slices `[offset : offset + limit]` **after** merging rather than paginating each IP independently.

> **Bounded-Scan Limitation:** To keep Pi-hole HTTP memory and latency bounded, scans cap at `DEFAULT_MAX_IP_WINDOWS = 10` windows and `DEFAULT_MAX_SCAN_QUERIES = 2000` raw queries (`is_truncated = True` and `truncation_reason` are returned when hit). Deep offsets beyond `max_scan_queries` or devices exceeding `max_ip_windows` will return partial global results marked truncated.

---

## 6. Per-Device Statistics & Retention Scope (`get_device_stats`)

`get_device_stats()` computes counts over `[window_start, window_end]` (default **24 hours**, maximum **168 hours / 7 days**):

- **Blocked (`blocked_queries`):** `GRAVITY`, `REGEX`, `DENYLIST`, `GRAVITY_CNAME`, `REGEX_CNAME`, `DENYLIST_CNAME`, `EXTERNAL_BLOCKED_IP`, `EXTERNAL_BLOCKED_NULL`, `EXTERNAL_BLOCKED_NXRA`, `EXTERNAL_BLOCKED_EDE15`.
- **Allowed (`allowed_queries`):** `FORWARDED`, `CACHE`, `CACHE_STALE`, `SPECIAL_DOMAIN`.
- **Other (`other_queries`):** Any remaining state (e.g., `RETRIED`, `RETRIED_DNSSEC`, `IN_PROGRESS`, `DBBUSY`, `UNKNOWN`), never conflated with allowed traffic.
- **Metrics:** `unique_queried_domains` (case-insensitive distinct domains), `last_activity_time`, and `block_percentage = round((blocked_queries / total_queries) * 100, 2)` (`0.0` when `total_queries == 0`).
- **Retention & Scan Caps:** Stats strictly reflect queries currently available in Pi-hole's rolling buffer within the scanned window (capped by `DEFAULT_MAX_STATS_QUERIES = 5000` and `DEFAULT_MAX_IP_WINDOWS = 10`) and expose `is_truncated` + `max_queries_scanned_limit`—never presented as lifetime totals.

---

## 7. Current Windows / Docker Localhost Limitations

In the current development setup (`LAN_BIND_IP=127.0.0.1` inside `docker-compose.yml`), Pi-hole runs inside Docker's bridge network (`lanshield_internal`). Live DNS queries arrive primarily from `127.0.0.1` (`localhost`) and `172.18.0.1` (Docker bridge NAT gateway), not physical LAN client IPs. `DeviceActivityService` classifies that traffic honestly as `infrastructure_shared` while remaining ready for real LAN client IP attribution once deployed on a LAN interface (`LAN_BIND_IP=<LAN host IP>` or Linux `host` networking).
