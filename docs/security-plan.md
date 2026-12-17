# LANShield — Security & Privacy Plan

> **Document Purpose:** Defines the security boundaries, threat mitigations, authentication design, network isolation rules, and privacy safeguards required for LANShield.

---

## 1. Core Security Principles (Mandatory Guardrails)

1. **Never Expose DNS Services Publicly:**
   - Exposing port `53` (UDP/TCP) to the WAN/internet turns LANShield into an **Open DNS Resolver**, which attackers abuse for **DNS Amplification DDoS attacks**.
   - LANShield's Docker setup binds DNS strictly to the LAN interface, and deployment documentation enforces UFW/iptables firewall rules blocking inbound port `53` from outside the local subnet.
2. **Never Hardcode Credentials:**
   - Database passwords, JWT signing keys, and Pi-hole API passwords live strictly in `.env` (which is listed in `.gitignore` and never committed to GitHub).
   - Provide a `.env.example` template with placeholder values only.
3. **No Unauthorized HTTPS Interception (No MITM):**
   - LANShield operates strictly at the **DNS layer**. It does **not** install fake root certificates, decrypt TLS traffic, or inspect HTTPS URLs/payloads.
4. **Never Modify the Physical Router Automatically:**
   - LANShield does not attempt UPnP, TR-069, SSH, or router-admin scraping to alter router DHCP/DNS settings.
   - Instead, LANShield provides clear, step-by-step **Setup Guides** inside the documentation/UI explaining how the user can point their router's IPv4/IPv6 DNS settings to LANShield safely.
5. **Protect All Administrative Endpoints:**
   - Every state-changing or data-reading endpoint (except `/health` and `/auth/login`) requires verified authentication.

---

## 2. Threat Model & Mitigations

| Threat / Risk | Impact | LANShield Mitigation |
| :--- | :--- | :--- |
| **Open DNS Resolver on Internet** | DDoS amplification abuse, bandwidth exhaustion. | Bind DNS to LAN IP only; firewall port `53` from WAN; configure Pi-hole to respond only on local interface (`PERMIT_ALL=false` / local-only listening). |
| **Unauthorized Dashboard Access** | Attacker disables blocking, exposes LAN devices, or alters DNS rules. | Mandatory JWT auth, Argon2id password hashing, login rate-limiting, `HttpOnly` refresh cookies, and LAN-only binding for admin UI. |
| **XSS / CSRF Token Theft** | Session hijacking in browser. | Short-lived access token in memory + refresh token in `HttpOnly; SameSite=Lax; Secure` cookie; strict CORS allowing only the configured frontend origin. |
| **Pi-hole API Credential Leak** | Direct unauthorized changes to Pi-hole. | Pi-hole app password stays strictly inside backend container env; frontend never calls Pi-hole directly. |
| **SQL Injection** | Database compromise. | SQLAlchemy parameterized ORM queries everywhere—zero raw string-interpolated SQL. |
| **Regex DoS (ReDoS) in Custom Rules** | Malicious or broken regex hangs Pi-hole FTL or FastAPI. | Validate regex length/complexity via Pydantic before syncing to Pi-hole. |
| **SSRF via Blocklist URLs** | Admin accidentally/maliciously enters internal URL (`http://169.254...` or `http://db:5432`). | Validate blocklist URLs: enforce `https://` scheme and block private/loopback IP literals before passing to Pi-hole. |
| **Excessive Network Surveillance** | Sensitive browsing history stored indefinitely. | **Data minimization:** Raw query logs expire quickly in Pi-hole (24–72h); PostgreSQL stores only numeric hourly aggregates and top-N counts. |

---

## 3. IPv4, IPv6 & Encrypted DNS Bypass Considerations

### 3.1 IPv4 & IPv6 Leak Prevention Guidance
- **Dual-Stack Listening:** Pi-hole must listen on both IPv4 and IPv6 so dual-stack phones/laptops don't bypass filtering via an ISP-provided IPv6 DNS server.
- **ULA (Unique Local Address) Recommendation:** Because ISP IPv6 prefixes can change periodically, LANShield recommends assigning a stable IPv6 ULA (`fd00::/8`) to the Linux host/Pi-hole container and configuring the router's RDNSS/DHCPv6 manually to advertise that address.

### 3.2 Encrypted DNS (DoH / DoT / DoQ) Bypasses
- **Why bypasses happen:** Chrome, Firefox, Android ("Private DNS"), and iOS apps can encrypt DNS inside port `443` (DoH) or `853` (DoT), routing around Pi-hole.
- **What LANShield can do cleanly:**
  1. Support blocking known **DoH canary domains** (e.g., `use-application-dns.net` for Firefox, `mask.icloud.com` / `mask-h2.icloud.com` awareness notes for Apple Private Relay).
  2. Provide an optional **"DoH Bypass Blocklist"** category that blocks well-known public DoH endpoint domains (`dns.google`, `cloudflare-dns.com`, etc.) so standard devices fall back to LAN DNS.
  3. Educate users in the Security/Setup Guide on optional manual router firewall rules (e.g., blocking outbound TCP `853` for DoT and redirecting/blocking outbound port `53` to force hardcoded IoT/Smart TV DNS traffic through Pi-hole).

---

## 4. Secure Docker Deployment Practices

1. **Non-Root Containers:** FastAPI and Nginx containers run under non-root Linux UIDs wherever supported.
2. **Network Segmentation:**
   - `internal_net` (`internal: true`): Connects `backend` <-> `db` (PostgreSQL). PostgreSQL has **zero** host port bindings in production (`ports:` omitted).
   - `frontend_net`: Connects `nginx` <-> `backend`.
   - `pihole` connects via `host` or `macvlan` for real LAN client IPs, plus a dedicated local bridge link or host gateway so `backend` reaches Pi-hole's API securely.
3. **Secrets Management:**
   - `.env` file permissions set to `chmod 600` on Linux host.
   - Required secrets: `POSTGRES_PASSWORD`, `JWT_SECRET_KEY`, `PIHOLE_API_PASSWORD`, `INITIAL_ADMIN_PASSWORD`.
4. **TLS for Dashboard:**
   - Nginx supports HTTPS on the LAN (using a self-signed or local CA certificate) so admin login credentials are never sent in plaintext over Wi-Fi.

### 4.1 Reverse-Proxy & TLS Deployment Note (Planned for W3.3)
- **Canonical Host & Scheme Forwarding:** TLS-terminating reverse proxies (Nginx/Caddy) placed in front of FastAPI must forward canonical `Host` and scheme information so `/api/v1/auth/refresh` same-origin validation aligns with the browser's `Origin`.
- **Explicit `CORS_ORIGINS` Fallback:** If scheme forwarding is not enabled on the backend proxy hop, the public HTTPS dashboard origin (for example `https://lanshield.local`) must be listed explicitly in `CORS_ORIGINS`.
- **Trusted Proxy Boundary:** Forwarded headers (`X-Forwarded-For`, `X-Forwarded-Proto`) must only be trusted from explicitly configured reverse-proxy IPs—never from arbitrary LAN or external clients.
- **Secure Refresh Cookies:** `COOKIE_SECURE` must be `true` whenever `APP_ENV=production` (enforced automatically by backend configuration validation).

### 4.2 Password Management & Session Behavior (W3.1 Step 3)
- **Validation Rules:** `PUT /api/v1/auth/password` requires a non-empty `current_password` (1–256 characters), requires `new_password` to contain 8–256 characters with at least 8 non-whitespace characters, rejects `new_password == current_password`, and never trims or mutates submitted password strings prior to Argon2id verification/hashing. HTTP `422` validation errors omit raw `input` values so submitted passwords are never echoed back.
- **Rate Limiting:** Password changes use an independent bounded sliding-window rate limiter (`password_change_rate_limiter`: 5 attempts per 15 minutes per client IP), isolated from login and refresh rate limits.
- **Session Retention & Revocation Scope:** After a successful password update, the caller's current browser session remains signed in (neither the in-memory access token nor the `HttpOnly` refresh cookie is cleared). Existing access and refresh tokens issued to other browsers/sessions are **not** revoked on password change and remain valid until natural expiry; server-side `token_version`-based cross-session revocation is deferred to a future database migration step.
