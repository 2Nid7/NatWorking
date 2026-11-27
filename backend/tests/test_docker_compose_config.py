"""
Automated configuration tests for Docker Compose and environment templates.

Validates that Pi-hole is configured securely in `docker-compose.yml` without
hardcoded secrets or unsafe public port bindings, and that existing services
(`postgres`) remain intact.
"""

from pathlib import Path
import yaml

# Resolve repository root directory (two levels up from backend/tests/)
ROOT_DIR = Path(__file__).resolve().parents[2]


def test_docker_compose_contains_postgres_and_pihole() -> None:
    """Verify docker-compose.yml defines both postgres and pihole services cleanly."""
    compose_path = ROOT_DIR / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    services = data["services"]
    assert "postgres" in services
    assert "pihole" in services

    pihole = services["pihole"]
    assert pihole["image"].startswith("pihole/pihole:")
    assert pihole["restart"] == "unless-stopped"
    assert "healthcheck" in pihole


def test_pihole_uses_env_password_persistent_volumes_and_safe_ports() -> None:
    """Ensure Pi-hole uses env-based credentials, persistent volumes, and LAN-bound ports."""
    compose_path = ROOT_DIR / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    pihole = data["services"]["pihole"]
    env = pihole["environment"]

    # Password must come from an environment variable substitution, never hardcoded
    assert env["FTLCONF_webserver_api_password"] == "${PIHOLE_API_PASSWORD}"
    assert "FTLCONF_dns_upstreams" in env

    # Verify persistent volumes cover Pi-hole config and DNS data
    volume_targets = [vol.split(":")[1] for vol in pihole["volumes"]]
    assert "/etc/pihole" in volume_targets
    assert "/etc/dnsmasq.d" in volume_targets

    # Verify DNS and web ports bind via LAN_BIND_IP (defaulting to 127.0.0.1), never 0.0.0.0
    ports = pihole["ports"]
    assert any("53:53/tcp" in port and "LAN_BIND_IP" in port for port in ports)
    assert any("53:53/udp" in port and "LAN_BIND_IP" in port for port in ports)
    assert all(not port.startswith("0.0.0.0:") for port in ports)
