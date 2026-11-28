# Step 7 — Complete DNS Functional Verification Report

> **Date Verified:** 2026-11-28  
> **Scope:** Independent functional verification of the Pi-hole Docker DNS filtering service (`lanshield-pihole`) running alongside Windows `SharedAccess` (`LAN_BIND_IP=127.0.0.1`).  
> **Configuration Preserved:** `LAN_BIND_IP=127.0.0.1`, Windows `SharedAccess` untouched, no `0.0.0.0` binding, no physical router changes, no new FastAPI code added.

---

## Summary of Results

| Test ID | Test Area | Result | Key Observation |
| :--- | :--- | :--- | :--- |
| **TEST 1** | Container Health & Logs | **PASS** | `lanshield-pihole` `running \| healthy`; FTL blocking enabled, 38 historical queries loaded, zero port-bind errors. |
| **TEST 2** | DNS Resolution (`127.0.0.1`) | **PASS** | `google.com`, `github.com`, and `wikipedia.org` resolved via `Resolve-DnsName` and `nslookup` against `127.0.0.1`. |
| **TEST 3** | DNS Blocking | **PASS** | Reserved test domain `step7-block.lanshield.test` returned `0.0.0.0` (A) and `::` (AAAA) once added to Pi-hole exact denylist. |
| **TEST 4** | Query Logs | **PASS** | Pi-hole `/api/queries` recorded UTC timestamps, query types (`A`/`AAAA`), status (`FORWARDED`, `CACHE`, `DENYLIST`), and reply types. |
| **TEST 5** | Persistence Across Restart | **PASS** | After `docker compose restart pihole`, container returned `healthy`, `step7-block.lanshield.test` remained blocked (`0.0.0.0`), and `google.com` resolved normally; test rule cleaned up afterward. |
| **TEST 6** | Network Safety | **PASS** | `docker port lanshield-pihole` exposed only `127.0.0.1:53` (TCP/UDP) and `127.0.0.1:8080->80/tcp`; unauthenticated API call returned `401`; Admin UI returned `200`. |
| **TEST 7** | Windows Host Compatibility | **PASS** | Windows `SharedAccess` (`svchost.exe`, `UDP 0.0.0.0:53`) remained `Running` with zero conflict against Docker's `127.0.0.1:53` listener. |

---

## Re-running Verification

Use the commented verification script added in [scripts/verify-pihole-dns.ps1](../../scripts/verify-pihole-dns.ps1) while Docker Desktop and `lanshield-pihole` are running:

```powershell
.\scripts\verify-pihole-dns.ps1
```
