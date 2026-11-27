# LANShield DNS & Pi-hole Troubleshooting Guide

> **Purpose:** Common issues encountered when running Pi-hole in Docker Compose and how to diagnose them safely.

---

## 1. Port `53` Is Already in Use (`Bind for ...:53 failed: port is already allocated`)

### On Linux (`systemd-resolved` conflict)
Check what process is holding port `53`:
```bash
sudo ss -tulpn | grep ':53 '
```
If `systemd-resolved` is bound:
1. Edit `/etc/systemd/resolved.conf` and set:
   ```ini
   DNS=9.9.9.9
   DNSStubListener=no
   ```
2. Restart the service: `sudo systemctl restart systemd-resolved`.
3. Update `/etc/resolv.conf` symlink if needed so host DNS still resolves cleanly.

### On Windows
Check which process owns port `53`:
```powershell
netstat -ano | Select-String ":53 "
```
Look up the PID in Task Manager or `Get-Process -Id <PID>`. If Docker/Hyper-V or `winnat` holds port `53`, bind `LAN_BIND_IP` to an unused local loopback/LAN IP or stop the conflicting local DNS service.

---

## 2. Pi-hole Container Healthcheck Shows `unhealthy`

Inspect the container logs and run the healthcheck command manually:
```bash
docker compose logs --tail=50 pihole
docker compose exec pihole dig +short @127.0.0.1 pi.hole
```
Common causes:
- **Container still booting:** Gravity initial download takes 10–30 seconds (`start_period: 30s`). Wait briefly and re-check `docker compose ps`.
- **Custom DNS port mismatch:** Ensure `FTLCONF_dns_port` was not changed away from `53` without updating the healthcheck.

---

## 3. Admin Interface (`http://127.0.0.1:8080/admin`) Cannot Be Reached

1. Confirm `lanshield-pihole` is running: `docker compose ps`.
2. Confirm `LAN_BIND_IP` and `PIHOLE_WEB_PORT` in `.env` match the URL you opened.
3. Verify Pi-hole's embedded web server is listening inside the container:
   ```bash
   docker compose exec pihole curl -I http://127.0.0.1/admin/
   ```

---

## 4. Settings Are Grayed Out / Read-Only in the Pi-hole Web UI

In **Pi-hole v6**, any option passed via an `FTLCONF_*` environment variable (like `FTLCONF_dns_upstreams` or `FTLCONF_webserver_api_password`) is locked in the Web UI so Docker Compose remains consistent across restarts. Update those values in `.env` and run `docker compose up -d pihole` to apply changes.

---

## 5. Ads Still Appear on Specific Devices or Streaming Apps

1. **Encrypted DNS (DoH/DoT) Bypass:** Browsers (Chrome/Firefox/Edge) or mobile OSes ("Private DNS") may send DNS queries over HTTPS (`443`) or TLS (`853`), bypassing Pi-hole.
2. **IPv6 DNS Leak:** Your router may advertise an ISP IPv6 DNS server alongside your IPv4 DNS setting.
3. **Same-Domain / Server-Side Ad Insertion (SSAI):** Platforms like YouTube (`googlevideo.com`), Amazon Prime Video, and JioHotstar often deliver ads from the same domain or video stream as content—these cannot be blocked by DNS alone (see [requirements.md](../requirements.md)).
