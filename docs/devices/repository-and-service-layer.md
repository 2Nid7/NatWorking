# LANShield — Device Repository & Service Layer Guide

> **Stage 3 (Step 9.3) Documentation**  
> **Purpose:** Explains in beginner-friendly language how `DeviceRepository`, `DeviceService`, IP address history, and duplicate active IP protection work together.

---

## 1. Repository vs. Service Layer (Why Separate Them?)

In a clean backend architecture, database queries and business rules live in two separate layers:

| Layer | File | What It Does | What It Does *Not* Do |
| :--- | :--- | :--- | :--- |
| **Repository** | [device_repo.py](../../backend/app/repositories/device_repo.py) | Runs SQLAlchemy queries (`SELECT`, `INSERT`, `UPDATE`, `DELETE`), pagination, and `INET`-to-string search casting. | Does **not** decide conflict policies, validate input rules, or roll back business errors. |
| **Service** | [device_service.py](../../backend/app/services/device_service.py) | Enforces business rules, validates inputs, checks for MAC/active-IP conflicts, handles `IntegrityError` rollbacks, and returns Pydantic DTOs. | Does **not** write raw SQL or know about HTTP routes/status codes (`HTTPException`). |

*(REST endpoints in Step 9.4 will call `DeviceService` and map domain exceptions like `DeviceNotFoundError` or `DuplicateDeviceConflictError` to HTTP `404` or `409`.)*

---

## 2. How a Device Registration Request Flows

```text
Caller passes DeviceCreateInput (validated by Pydantic + network_validators)
        │
        ▼
DeviceService.register_device()
  1. Checks if mac_address already belongs to another Device -> DuplicateDeviceConflictError
  2. Checks each initial IPv4/IPv6 against active rows in device_ips -> DuplicateDeviceConflictError
  3. Builds Device + initial DeviceIP rows (status, device_type, filtering_mode metadata)
        │
        ▼
DeviceRepository.create_device()
  4. Attaches DeviceIP rows via Device.ips relationship
  5. Calls session.add(), commit(), refresh()
        │
        ▼
Returns DeviceResponse (including UUID and serialized IPv4/IPv6 list)
```

---

## 3. How IP Address History Works (`is_active`)

Instead of deleting or overwriting an IP address when a router's DHCP lease expires:
- Each row in `device_ips` has an `is_active` boolean (`true` = currently assigned, `false` = historical).
- Calling `DeviceService.deactivate_ip(device_id, ip)` sets `is_active = false`, `is_primary = false`, and stamps `expires_at` / `last_seen_at`—**preserving the historical row** in PostgreSQL.
- Calling `DeviceService.get_device_ip_history(device_id, active_only=False)` returns both current and past IPs, while `active_only=True` filters to active IPs only.
- When `associate_ip()` sees an IP that is **already active on the same device**, it simply refreshes `last_seen_at` (`touch_device_ip`) without creating duplicate rows or altering historical records.

---

## 4. How Duplicate Active IPs Are Handled (No Silent Transfers)

Suppose Phone A currently has `192.168.1.25` (`is_active = true`), and someone tries to assign `192.168.1.25` to Smart TV B:
1. **Service check:** `DeviceService.associate_ip()` queries `get_active_ip_record("192.168.1.25")` and sees it belongs to Phone A (`existing_active.device_id != device.id`). It immediately raises `DuplicateDeviceConflictError` rather than silently stealing the IP.
2. **Database safety net:** PostgreSQL enforces the partial unique index `uq_device_ips_active_ip` (`WHERE is_active = true`). Even under concurrent race conditions, PostgreSQL rejects a duplicate active IP with `IntegrityError`, which `DeviceService` catches, rolls back (`session.rollback()`), and translates into `DuplicateDeviceConflictError`.
3. **Explicit reassignment workflow:** To move an IP after DHCP turnover, deactivate it on the old device first (`deactivate_ip`), then associate it with the new device (`associate_ip`). Both devices keep clean, accurate history.

---

## 5. Business Rules vs. Database Operations Summary

- **Database operations (`DeviceRepository`):** `create_device`, `get_device_by_id`, `get_device_by_mac`, `list_devices`, `search_devices`, `update_device`, `delete_device`, `get_device_ips`, `get_ip_associations_for_ips`, `get_active_ip_record`, `get_device_active_ip_record`, `clear_primary_flag`, `add_device_ip`, `touch_device_ip`, `deactivate_device_ip`.
- **Business rules (`DeviceService` & validators):** Normalizing names/hostnames/MACs/IPs, flagging locally administered MACs (`is_randomized_mac` as an IEEE 802.3 indicator, not proof of randomization), preserving `filtering_mode` as metadata only, rejecting cross-device active IP transfers, refreshing `last_seen_at` on re-observation, and rolling back on `IntegrityError`.

---

## 6. Atomic Transaction Ownership (`flush()` vs. `commit()` & Rollback)

### Why Repositories Never Call `commit()`
In SQLAlchemy:
- **`flush()`** sends `INSERT` / `UPDATE` / `DELETE` SQL statements to PostgreSQL inside the **currently open transaction** so database constraints (`UNIQUE`, `CHECK`, foreign keys) are checked and generated fields (`created_at`, `id`) are populated—**without** making changes permanent yet.
- **`commit()`** permanently saves **everything** flushed in that transaction so far.
- **`rollback()`** undoes **everything** flushed in that transaction since it started.

### How LANShield Prevents Half-Finished Mutations
1. **Authentication runs first:** `require_admin` reads the current `User` using `get_db_session()`, which automatically starts SQLAlchemy's transaction on that `AsyncSession` (we avoid calling `session.begin()` afterward so there are no nested-transaction errors).
2. **Device mutation flushes:** The API route calls `DeviceService.<method>(..., commit=False)`, which calls `DeviceRepository` and `flush()`es the device or IP change.
3. **Audit entry flushes:** The API route calls `record_audit_log(...)`, which adds the `AuditLog` row and `flush()`es it in the **exact same transaction**.
4. **Single `commit()` or full `rollback()`:**
   - If **both** succeed -> the route executes a single `await session.commit()`, saving the device change and its audit log atomically.
   - If **either** fails (validation error, conflict, or an unexpected database error during audit insertion) -> `await session.rollback()` runs, leaving zero partial rows in PostgreSQL.
5. **Standalone `DeviceService` usage:** When `DeviceService` is called directly outside an API transaction (`commit=True`, default), `DeviceService` itself owns the single `commit()` / `rollback()` boundary.

---

## 7. Historical IP Ownership & Query-Attribution Readiness (Step 9.5.2)

### Why IP Addresses Are Not Permanent Device Identities
On real home and office networks, routers hand out IPv4 addresses via **DHCP leases** and mobile/desktop operating systems rotate temporary **IPv6 privacy addresses**. Device A might use `192.168.1.50` yesterday, disconnect, and Device B might lease `192.168.1.50` today. If LANShield stored only a single `current_ip` column on `devices`, yesterday's DNS queries from Device A would be misattributed to Device B.

### How IP Ownership History & Retention Work
- Every assignment lives in `device_ips` with `first_seen_at`, `last_seen_at`, `expires_at`, and `is_active`.
- When an IP is deactivated (`DeviceRepository.deactivate_device_ip()`), the row stays in PostgreSQL with `is_active = false`, `is_primary = false`, and `last_seen_at = now`.
- **Expiry clamping rule:** `expires_at` is set to `now` if it was `NULL` or later than `now`, and is **never extended** if it was already in the past. Retaining historical rows lets LANShield reconstruct exactly which device owned an IP at any past timestamp.

### Why Half-Open Intervals `[first_seen_at, expires_at)` Are Used
`DeviceIP.covers_timestamp(query_time)` evaluates ownership in UTC without any grace-period tolerance:
- **Active association:** `first_seen_at <= query_time` and (`expires_at IS NULL` or `query_time < expires_at`).
- **Inactive association:** `first_seen_at <= query_time` and `query_time < expires_at`. (Inspection of PostgreSQL `device_ips` confirmed `0` legacy inactive rows with `NULL expires_at` because `deactivate_device_ip()` always sets `expires_at`; for defensive safety, any hypothetical inactive row with `NULL expires_at` falls back conservatively to `last_seen_at` as its exclusive upper bound rather than staying open-ended.)

Using an **inclusive start** (`<=`) and **exclusive end** (`<`) guarantees zero overlap during rapid IP turnover: if Device A releases an IP at `12:00:00Z` (`expires_at = 12:00:00Z`) and Device B acquires it at `12:00:00Z` (`first_seen_at = 12:00:00Z`), a query at `12:00:00Z` matches **only Device B**, never both devices.

### How Batch Lookup Avoids N+1 Queries
`DeviceRepository.get_ip_associations_for_ips(ip_addresses)` accepts any sequence of IPv4/IPv6 strings, returns `[]` immediately on empty input, normalizes and deduplicates the addresses via `normalize_and_validate_ip()`, and runs **one** SQLAlchemy `SELECT` with `WHERE ip_address IN (...)` and `joinedload(DeviceIP.device)` (calling `.unique()`). Even when a DNS query page contains 50 distinct IPs across active and historical owners, PostgreSQL executes **1 SQL query total** rather than `1 + N` queries.

### Database Index Review (`EXPLAIN ANALYZE` Decision)
Existing `device_ips` indexes (`ix_device_ips_ip_address`, `uq_device_ips_active_ip`, `ix_device_ips_device_id`, `ix_device_ips_is_active`) were evaluated against live PostgreSQL with 5,000 synthetic `device_ips` rows across 200 devices using `EXPLAIN (ANALYZE, BUFFERS)` for the batch `ip_address = ANY(...)` `JOIN devices` query:
- PostgreSQL selected a `Bitmap Index Scan on ix_device_ips_ip_address` (0.041 ms heap scan; **0.164 ms total execution time**).
- Because `get_ip_associations_for_ips()` intentionally loads all historical and active windows for a batch of IPs in one shot (without filtering all rows by a single timestamp predicate in SQL), a composite index `(ip_address, first_seen_at, expires_at)` would not narrow the scan further and would only add B-tree write overhead. **Decision:** Keep the existing `ix_device_ips_ip_address` index and add no extra migration.
