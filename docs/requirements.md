# LANShield — System Requirements & Technical Limitations

> **Document Purpose:** Defines *what* LANShield must do (functional requirements), *how well* it must perform and stay secure (non-functional requirements), *what platforms* it supports, and—most importantly—**what DNS filtering technically can and cannot block**.

---

## 1. Project Objective

**LANShield** is a centralized, network-wide DNS filtering management system designed for a local area network (LAN). Instead of installing ad-blockers individually on every phone, laptop, Smart TV, or IoT device, devices use LANShield's DNS layer (powered by Pi-hole) as their local DNS resolver.

LANShield separates the **DNS Engine** (which answers DNS queries fast) from the **Management Platform** (a Python/FastAPI backend, PostgreSQL database, and React/TypeScript dashboard) so administrators can manage policies, devices, analytics, and OTT streaming compatibility cleanly without modifying their physical router automatically.

---

## 2. Supported Targets & Realistic Expectations

| Target Platform | How Ads & Trackers Work | What DNS Filtering Can Block | What DNS Filtering Cannot Block (Limitations) |
| :--- | :--- | :--- | :--- |
| **1. Websites & Browsers** | Third-party ad networks (`doubleclick.net`, `googlesyndication.com`), analytics scripts, and tracker beacons. | External ad-serving domains, third-party trackers, malicious/phishing domains, telemetry endpoints. | **First-party ads** hosted on the website's own domain (e.g., `example.com/ads/banner.jpg`) and **empty ad boxes/cosmetic layout gaps** (DNS cannot inspect HTML/CSS). |
| **2. YouTube** | Pre-roll, mid-roll, and banner ads often served from `googlevideo.com` subdomains alongside real video chunks. | Telemetry, logging, and some standalone doubleclick/ad-config endpoints. | **In-stream video ads** served from the exact same `googlevideo.com` domain pool as legitimate video. Blocking `googlevideo.com` breaks YouTube playback. |
| **3. Amazon Prime Video** | Ad-supported tiers inject ads via Server-Side Ad Insertion (SSAI) or shared AWS CloudFront media CDNs. | Amazon device/app telemetry and third-party analytics domains (e.g., `device-metrics-us.amazon.com`). | **Server-side stitched ads** delivered inside the main video manifest/stream from shared CDN domains. |
| **4. JioHotstar** | Live sports and VOD streams frequently mix ad segments via SSAI or regional CDN endpoints, alongside app-level analytics. | Third-party ad-tech SDK domains, mobile attribution trackers, and standalone telemetry domains. | **SSAI video ads** stitched directly into the HLS/DASH video stream and ads served from primary content delivery domains. |
| **5. Mobile Applications** | In-app ad SDKs (AdMob, Unity Ads, AppLovin, Meta Audience Network) and background analytics SDKs. | Most third-party ad SDK networks and telemetry trackers. | Ads embedded inside first-party app APIs, or apps using **hardcoded DNS** (`8.8.8.8`) or **DNS-over-HTTPS (DoH)** bypassing the LAN DNS. |
| **6. Smart TVs** | Home-screen promotional tiles, ACR (Automatic Content Recognition) telemetry, and app-store tracking. | ACR/telemetry domains (e.g., Samsung, LG, Sony, Android TV logging endpoints) and third-party ad tiles. | Hardcoded DNS resolvers inside TV firmware (unless blocked at router/firewall manually) or promotional tiles served from the TV OS update/store domain. |
| **7. IoT Devices** | Smart plugs, cameras, voice assistants, and appliances phoning home with usage telemetry. | Unnecessary telemetry, analytics, and third-party tracking endpoints. | Firmware-hardcoded IP addresses (no DNS lookup used) or devices that refuse to work if telemetry domains are blocked. |

---

## 3. Deep Dive: Technical Limitations of DNS Filtering

For anyone learning network engineering, it is critical to understand **where DNS sits** in the network stack and why it is not a magic bullet for every ad:

1. **DNS Only Sees Domain Names, Not Content or URLs:**
   - When your browser visits `https://site.com/ads/promo.mp4`, your device only asks the DNS server: *"What is the IP address of `site.com`?"*
   - DNS **never sees** `/ads/promo.mp4`, query strings, HTML tags, or HTTPS payloads. Because HTTPS traffic is encrypted—and LANShield strictly forbids unauthorized HTTPS interception (MITM)—LANShield only decides **Allow** or **Block** at the domain level.

2. **The Same-Domain / Server-Side Ad Insertion (SSAI) Problem:**
   - Platforms like YouTube, Prime Video, and JioHotstar increasingly serve video content and advertisements from the **exact same domain** or stitch ad video chunks into the single video stream on their servers before sending it to you.
   - If you block that domain via DNS, both the ad *and* the movie/video stop loading.

3. **Encrypted DNS Bypasses (DoH, DoT, DoQ):**
   - Modern browsers (Chrome, Edge, Firefox) and mobile OSes (Android Private DNS, iOS iCloud Private Relay) often use **DNS-over-HTTPS (DoH)** on port `443` or **DNS-over-TLS (DoT)** on port `853`.
   - When a client uses DoH/DoT, its DNS queries go straight to Cloudflare (`1.1.1.1`) or Google (`8.8.8.8`) inside an encrypted tunnel, completely bypassing Pi-hole and LANShield.

4. **Hardcoded DNS & Direct IP Connections:**
   - Some Smart TVs and IoT devices ignore the DNS server handed out by the router (DHCP) and send plain DNS packets directly to `8.8.8.8:53`, or connect directly to hardcoded IP addresses without doing a DNS lookup at all.

5. **IPv6 DNS Leaks:**
   - Even if your router points IPv4 DNS to LANShield, an ISP router may advertise its own **IPv6 DNS server** via Router Advertisements (RDNSS) or DHCPv6. Dual-stack devices (phones, PCs) often prefer IPv6 and bypass an IPv4-only filter.

---

## 4. Functional Requirements (FR)

| ID | Module | Requirement Description |
| :--- | :--- | :--- |
| **FR-01** | DNS Filtering Management | Admin can view DNS engine health/status, globally enable/disable filtering, or pause filtering for a timed duration (e.g., 5m, 15m, 30m) via supported Pi-hole APIs. |
| **FR-02** | Blocklist Management | Admin can add, enable, disable, categorize (Ads, Trackers, Telemetry, Smart TV, Malware), and remove external blocklist URLs, and trigger a Pi-hole Gravity sync. |
| **FR-03** | Allowlist & Custom Rules | Admin can add/remove exact or wildcard/regex allowlist and custom blocklist entries globally or scoped to specific policy groups. |
| **FR-04** | Device Management | System discovers LAN devices (via Pi-hole client/network data), tracks IPv4/IPv6 addresses, and lets the admin assign friendly names, device types (Smart TV, Mobile, IoT, PC), and notes. |
| **FR-05** | Device-Specific Policies | Admin can create policy groups (e.g., *Strict IoT*, *Family*, *Work Bypass*) and assign devices to groups so each device gets tailored blocklists/allowlists. |
| **FR-06** | DNS Activity Monitoring | Admin can inspect recent DNS queries (timestamp, client/device, queried domain, query type, status: allowed/blocked) with filtering and search. |
| **FR-07** | Dashboard Analytics | System displays total queries, blocked count, block percentage, time-series activity graphs, top blocked domains, and top active/blocked devices. |
| **FR-08** | User Authentication | All administrative endpoints and UI pages require authenticated access (login/logout, secure token/session handling, password management). |
| **FR-09** | OTT Compatibility Research | Dedicated module documenting streaming service behavior (YouTube, Prime Video, JioHotstar, Smart TVs), known breakages, safe/unsafe domains, and curated compatibility presets. |

---

## 5. Non-Functional Requirements (NFR)

| Category | Requirement |
| :--- | :--- |
| **Reliability & Separation** | If the FastAPI backend, React frontend, or PostgreSQL database restarts or goes down, **Pi-hole must continue resolving LAN DNS queries uninterrupted**. |
| **Performance** | DNS resolution latency added by Pi-hole should stay under typical LAN cache/upstream overhead (< 5 ms for cached hits); Dashboard API endpoints should respond in < 300 ms for normal queries. |
| **Security** | DNS ports (`53/UDP`, `53/TCP`) must **never** be exposed to the public internet. All secrets stored in environment variables. Zero hardcoded credentials. No automated modification of the user's physical router. |
| **Privacy & Data Minimization** | Avoid storing unnecessary sensitive network data. Use configurable log retention (e.g., aggregate daily/hourly stats in PostgreSQL and prune raw query records automatically). |
| **IPv4 & IPv6 Support** | Architecture must account for dual-stack networks, IPv6 client identification, and documenting/preventing IPv6 DNS leaks. |
| **Maintainability & Modularity** | Clear separation of concerns, type safety (TypeScript + Python type hints/Pydantic), beginner-friendly naming, thorough docstrings/comments, and unit/integration tests for every feature. |
| **Deployment** | Fully containerized with Docker Compose targeting Linux hosts, reproducible via `.env` configuration. |
