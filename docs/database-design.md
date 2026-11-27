# LANShield — Database Design (PostgreSQL)

> **Document Purpose:** Defines the PostgreSQL relational schema, explains why each table exists, shows how tables relate, and outlines privacy and indexing practices.

---

## 1. Design Philosophy: What Lives in PostgreSQL vs Pi-hole?

LANShield intentionally avoids duplicating Pi-hole's internal engine databases (`gravity.db` and `pihole-FTL.db`):

- **Pi-hole owns:** Millions of individual blocked domains inside compiled Gravity indexes, raw real-time DNS query ring-buffers, and live DNS cache metrics.
- **PostgreSQL owns:**
  1. **User accounts & authentication state** (which Pi-hole doesn't support at a multi-admin app level).
  2. **Rich device metadata** (friendly names, device categories like `Smart TV` or `IoT`, manufacturer notes).
  3. **Policy blueprints & rule metadata** (descriptions, categories, OTT tags, enabled state) synced to Pi-hole groups.
  4. **OTT Compatibility Research knowledge base** (tested behavior for YouTube, Prime Video, JioHotstar, Smart TVs).
  5. **Time-bucketed analytics & audit logs** (compact historical trends without storing months of sensitive per-user browsing history).

---

## 2. Entity-Relationship Diagram (ERD)

```text
+------------------+         +--------------------+
|      users       |1       *|     audit_logs     |
+------------------+---------+--------------------+
| id (PK)          |         | id (PK)            |
| username         |         | user_id (FK)       |
| password_hash    |         | action             |
| role             |         | target_type        |
| is_active        |         | target_id          |
+------------------+         | details (JSONB)    |
                             | created_at         |
                             +--------------------+

+------------------+         +--------------------+         +------------------+
|  policy_groups   |1       *|      devices       |1       *|    device_ips    |
+------------------+---------+--------------------+---------+------------------+
| id (PK)          |         | id (PK)            |         | id (PK)          |
| pihole_group_id  |         | policy_group_id(FK)|         | device_id (FK)   |
| name             |         | mac_address        |         | ip_address (INET)|
| description      |         | hostname           |         | ip_version (4/6) |
| strictness_level |         | friendly_name      |         | last_seen_at     |
| is_default       |         | device_type        |         +------------------+
+------------------+         | is_managed         |
        |                    +--------------------+
        |
        | *   (Many-to-Many via group_blocklists & group_domain_rules)
        +---------------------------------+
        |                                 |
        v *                               v *
+------------------+             +--------------------+
|    blocklists    |             |    domain_rules    |
+------------------+             +--------------------+
| id (PK)          |             | id (PK)            |
| pihole_list_id   |             | pihole_domain_id   |
| url              |             | domain             |
| name             |             | rule_type          | (allow / deny)
| category         |             | match_type         | (exact / regex)
| is_enabled       |             | comment            |
| ott_safe_rating  |             | is_enabled         |
+------------------+             +--------------------+

+-----------------------------+  +--------------------+
|  ott_compatibility_notes    |  |  analytics_hourly  |
+-----------------------------+  +--------------------+
| id (PK)                     |  | id (PK)            |
| service_name                |  | bucket_hour        |
| platform_type               |  | total_queries      |
| ad_delivery_mechanism       |  | blocked_queries    |
| dns_blockable_status        |  | cached_queries     |
| known_safe_domains (JSONB)  |  | active_devices     |
| problematic_domains (JSONB) |  | top_blocked (JSONB)|
| findings_summary            |  +--------------------+
| last_tested_at              |
+-----------------------------+
```

---

## 3. Detailed Table Specifications

### 3.1 `users` — Admin Accounts
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PK, DEFAULT gen_random_uuid()` | Unique user identifier. |
| `username` | `VARCHAR(64)` | `UNIQUE, NOT NULL` | Login username. |
| `email` | `VARCHAR(255)` | `UNIQUE, NULL` | Optional admin email. |
| `password_hash` | `TEXT` | `NOT NULL` | Argon2id password hash (never plaintext). |
| `role` | `VARCHAR(32)` | `NOT NULL, DEFAULT 'admin'` | Future-proof RBAC (`admin`, `viewer`). |
| `is_active` | `BOOLEAN` | `NOT NULL, DEFAULT true` | Allows disabling accounts safely. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL, DEFAULT now()` | Account creation time. |
| `last_login_at` | `TIMESTAMPTZ` | `NULL` | Security auditing. |

### 3.2 `policy_groups` — Device Filtering Profiles
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PK` | Internal LANShield ID. |
| `pihole_group_id` | `INTEGER` | `UNIQUE, NULL` | Maps 1:1 to Pi-hole's internal group ID (`0` = Default). |
| `name` | `VARCHAR(100)` | `UNIQUE, NOT NULL` | e.g., `Default`, `Strict IoT`, `Smart TV Safe`, `Bypass`. |
| `description` | `TEXT` | `NULL` | Explains the purpose of this policy in plain English. |
| `strictness_level` | `VARCHAR(32)` | `NOT NULL, DEFAULT 'standard'` | `minimal`, `standard`, `strict`, `bypass`. |
| `is_enabled` | `BOOLEAN` | `NOT NULL, DEFAULT true` | Whether this policy is active in Pi-hole. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL, DEFAULT now()` | Timestamp. |

### 3.3 `devices` & `device_ips` — Discovered LAN Devices
Separating `devices` from `device_ips` solves **dual-stack IPv4 + IPv6** attribution cleanly: one Smart TV can have one IPv4 address and multiple IPv6 addresses pointing to the same `device_id`.

**`devices`:**
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PK` | Unique device ID. |
| `mac_address` | `MACADDR` | `UNIQUE, NULL` | Native PostgreSQL MAC type (nullable if L2 MAC is unavailable). |
| `pihole_client_id` | `INTEGER` | `NULL` | Corresponding client entry ID in Pi-hole. |
| `friendly_name` | `VARCHAR(120)` | `NOT NULL` | User-assigned name (e.g., `"Living Room LG TV"`). |
| `hostname` | `VARCHAR(255)` | `NULL` | Network hostname discovered via DNS/mDNS/ARP. |
| `vendor` | `VARCHAR(120)` | `NULL` | Optional hardware vendor (from OUI lookup). |
| `device_type` | `VARCHAR(40)` | `NOT NULL, DEFAULT 'unknown'` | `browser_pc`, `mobile`, `smart_tv`, `iot`, `other`. |
| `policy_group_id` | `UUID` | `FK -> policy_groups.id` | Assigned filtering policy. |
| `first_seen_at` | `TIMESTAMPTZ` | `NOT NULL, DEFAULT now()` | First discovery time. |
| `last_seen_at` | `TIMESTAMPTZ` | `NOT NULL, DEFAULT now()` | Last DNS activity timestamp. |

**`device_ips`:**
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PK` | Row ID. |
| `device_id` | `UUID` | `FK -> devices.id ON DELETE CASCADE` | Parent device. |
| `ip_address` | `INET` | `UNIQUE, NOT NULL` | PostgreSQL native `INET` supports both IPv4 and IPv6! |
| `ip_version` | `SMALLINT` | `NOT NULL` | `4` or `6`. |
| `last_seen_at` | `TIMESTAMPTZ` | `NOT NULL, DEFAULT now()` | Helps prune stale temporary IPv6 addresses. |

### 3.4 `blocklists` & `group_blocklists`
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PK` | Internal list ID. |
| `pihole_list_id` | `INTEGER` | `UNIQUE, NULL` | Synced Pi-hole adlist ID. |
| `name` | `VARCHAR(120)` | `NOT NULL` | Human-friendly name (e.g., `"HaGeZi Light"`). |
| `url` | `TEXT` | `UNIQUE, NOT NULL` | Source URL of the blocklist. |
| `category` | `VARCHAR(50)` | `NOT NULL` | `ads`, `trackers`, `telemetry`, `smart_tv`, `malware`, `doh_bypass`. |
| `ott_safe_rating` | `VARCHAR(32)` | `NOT NULL, DEFAULT 'untested'` | `safe`, `caution`, `breaks_ott`, `untested`. |
| `is_enabled` | `BOOLEAN` | `NOT NULL, DEFAULT true` | Active status. |
| `last_synced_at` | `TIMESTAMPTZ` | `NULL` | Last Gravity sync timestamp. |

`group_blocklists` (`policy_group_id`, `blocklist_id` composite PK) links which blocklists apply to which policies.

### 3.5 `domain_rules` & `group_domain_rules` (Allowlist / Custom Denylist)
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PK` | Rule ID. |
| `pihole_domain_id` | `INTEGER` | `UNIQUE, NULL` | Synced Pi-hole domain rule ID. |
| `domain` | `TEXT` | `NOT NULL` | Exact domain or regex pattern. |
| `rule_type` | `VARCHAR(16)` | `NOT NULL` | `allow` or `deny`. |
| `match_type` | `VARCHAR(16)` | `NOT NULL` | `exact` or `regex`. |
| `comment` | `TEXT` | `NULL` | Explains *why* this rule exists (e.g., `"Required for JioHotstar login"`). |
| `is_enabled` | `BOOLEAN` | `NOT NULL, DEFAULT true` | Active toggle. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL, DEFAULT now()` | Timestamp. |

### 3.6 `ott_compatibility_notes` — OTT Compatibility Research Module
| Column | Type | Constraints | Purpose |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | `PK` | Entry ID. |
| `service_name` | `VARCHAR(100)` | `NOT NULL` | e.g., `YouTube`, `Amazon Prime Video`, `JioHotstar`, `Samsung Tizen TV`. |
| `platform_type` | `VARCHAR(50)` | `NOT NULL` | `web_browser`, `mobile_app`, `smart_tv`. |
| `ad_delivery_mechanism` | `VARCHAR(80)` | `NOT NULL` | e.g., `SSAI`, `First-Party Shared CDN`, `Third-Party Ad SDK`. |
| `dns_blockable_status` | `VARCHAR(40)` | `NOT NULL` | `fully_blockable`, `partially_blockable`, `not_blockable_via_dns`. |
| `safe_block_domains` | `JSONB` | `NOT NULL, DEFAULT '[]'` | Telemetry/ad domains safe to block without breaking streams. |
| `breaking_domains` | `JSONB` | `NOT NULL, DEFAULT '[]'` | Domains that **must remain allowed** or playback fails. |
| `findings_summary` | `TEXT` | `NOT NULL` | Clear beginner-friendly explanation of test findings. |
| `last_tested_at` | `TIMESTAMPTZ` | `NOT NULL, DEFAULT now()` | When this finding was verified. |

### 3.7 `analytics_hourly` & `audit_logs`
- **`analytics_hourly`:** Indexed by `bucket_hour` (`TIMESTAMPTZ UNIQUE`). Stores `total_queries`, `blocked_queries`, `cached_queries`, `active_devices`, and `top_blocked_domains` / `top_clients` (`JSONB` top-10 snapshots). Retention policy keeps hourly rollups cleanly bounded (e.g., 90 days) without storing raw per-query user browsing logs in PostgreSQL.
- **`audit_logs`:** Tracks administrative changes (`user_id`, `action`, `target_type`, `target_id`, `details JSONB`, `created_at`) for accountability and troubleshooting.

---

## 4. Indexing & Privacy Guidelines

1. **Indexes:**
   - B-tree indexes on `device_ips(ip_address)`, `devices(mac_address)`, `domain_rules(domain)`, `analytics_hourly(bucket_hour DESC)`, and `audit_logs(created_at DESC)`.
2. **Privacy / Data Minimization:**
   - **Never store full raw query logs permanently in PostgreSQL.** Keep Pi-hole's internal query log window short (e.g., 24–72 hours) and only aggregate non-identifying numerical totals and top-N counts in `analytics_hourly`.
   - Never store sensitive credential fields unhashed or outside `.env`.
