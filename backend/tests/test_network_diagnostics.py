"""
Comprehensive unit and REST API tests for Task W1:
`NetworkDiagnosticsService` and `GET /api/v1/network/diagnostics`.

Uses mocks and FastAPI dependency overrides for OS inspection queries so all
Windows/Linux/permission/conflict edge cases execute deterministically without
mutating host networking or Windows service state.
"""

from datetime import datetime, timezone
import subprocess
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock, patch
import uuid
import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_admin
from app.api.v1.network import get_network_diagnostics_service
from app.db.session import get_db_session
from app.main import app
from app.models.user import User
from app.schemas.network import (
    AdapterConnectionStatus,
    AdapterType,
    NetworkDiagnosticsResponse,
    PlatformSupportStatus,
    PortAvailabilityStatus,
    PortDiagnosticInfo,
    SharedAccessStatus,
)
from app.services.network_diagnostics_service import (
    NetworkDiagnosticsService,
    _default_windows_powershell_collector,
)


def _make_user(role: str = "admin") -> User:
    """Create an in-memory user object for route authentication/role tests."""
    return User(
        id=uuid.uuid4(),
        username=f"netdiag_{role}",
        password_hash="hashed",
        role=role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )


async def _override_mock_db():
    """Yield an AsyncMock DB session so auth tests do not require live PostgreSQL."""
    yield AsyncMock(spec=AsyncSession)


def _snapshot(
    adapters=None,
    ips=None,
    udp53=None,
    tcp53=None,
    shared_access=None,
    adapters_ok: bool = True,
) -> Dict[str, Any]:
    """Build a clean mock Windows diagnostic JSON snapshot."""
    return {
        "adapters_ok": adapters_ok,
        "adapters_error": None,
        "adapters": adapters if adapters is not None else [],
        "ips": ips if ips is not None else [],
        "udp53": udp53 if udp53 is not None else {"ok": True, "entries": [], "error": None},
        "tcp53": tcp53 if tcp53 is not None else {"ok": True, "entries": [], "error": None},
        "shared_access": (
            shared_access
            if shared_access is not None
            else {"ok": True, "status": "Stopped", "start_type": "Manual", "error": None}
        ),
    }


async def test_active_wifi_ethernet_disconnected_loopback_virtual_apipa_and_ipv6() -> None:
    """
    Covers scenarios 1, 2, 3, 4, 5, 6, 7, 8, 13, and 18:
    - Physical Wi-Fi & Ethernet up -> eligible LAN candidates (Ethernet prioritized)
    - Disconnected Ethernet adapter -> excluded
    - Loopback IPv4/IPv6 -> excluded (`is_loopback=True`)
    - Virtual adapter misleadingly named "Wi-Fi" -> classified `virtual`, NOT `wifi`
    - APIPA 169.254.x.x -> `has_apipa_ipv4=True`, `has_ipv6_link_local=False`, excluded from LAN candidates
    - Dual-stack healthy Wi-Fi with `fe80::` -> `has_apipa_ipv4=False`, `has_ipv6_link_local=True`, stays eligible
    - IPv6 zone suffix `%6` handled cleanly
    - SharedAccess stopped -> `stopped` with zero SharedAccess warnings
    """
    sample = _snapshot(
        adapters=[
            {
                "Name": "Ethernet",
                "InterfaceDescription": "Realtek PCIe GbE Family Controller",
                "InterfaceIndex": 3,
                "Status": "Up",
                "MediaConnectionState": "Connected",
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": "802_3",
            },
            {
                "Name": "Wi-Fi",
                "InterfaceDescription": "Intel(R) Wi-Fi 6E AX211 160MHz",
                "InterfaceIndex": 6,
                "Status": "Up",
                "MediaConnectionState": "Connected",
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": "Native802_11",
            },
            {
                "Name": "Secondary Ethernet",
                "InterfaceDescription": "USB GbE Adapter",
                "InterfaceIndex": 9,
                "Status": "Disconnected",
                "MediaConnectionState": "Disconnected",
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": "14",
            },
            {
                # Misleading name "Wi-Fi" on a virtual adapter must still classify virtual
                "Name": "Wi-Fi Virtual Test",
                "InterfaceDescription": "Microsoft Wi-Fi Direct Virtual Adapter",
                "InterfaceIndex": 14,
                "Status": "Up",
                "MediaConnectionState": "Connected",
                "HardwareInterface": False,
                "Virtual": True,
                "NdisPhysicalMedium": "9",
            },
            {
                "Name": "APIPA Link",
                "InterfaceDescription": "Realtek PCIe 2.5GbE Family Controller",
                "InterfaceIndex": 18,
                "Status": "Up",
                "MediaConnectionState": "Connected",
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": "14",
            },
        ],
        ips=[
            {"InterfaceIndex": 3, "InterfaceAlias": "Ethernet", "IPAddress": "192.168.1.20", "AddressState": "Preferred"},
            {"InterfaceIndex": 6, "InterfaceAlias": "Wi-Fi", "IPAddress": "192.168.29.243", "AddressState": "Preferred"},
            {"InterfaceIndex": 6, "InterfaceAlias": "Wi-Fi", "IPAddress": "fe80::c39f:c80b:45b6:28e6%6", "AddressState": "Preferred"},
            {"InterfaceIndex": 6, "InterfaceAlias": "Wi-Fi", "IPAddress": "2405:201:c042:504f::10", "AddressState": "Preferred"},
            {"InterfaceIndex": 9, "InterfaceAlias": "Secondary Ethernet", "IPAddress": "169.254.153.126", "AddressState": "Tentative"},
            {"InterfaceIndex": 14, "InterfaceAlias": "Wi-Fi Virtual Test", "IPAddress": "192.168.137.1", "AddressState": "Preferred"},
            {"InterfaceIndex": 18, "InterfaceAlias": "APIPA Link", "IPAddress": "169.254.10.50", "AddressState": "Preferred"},
            {"InterfaceIndex": 1, "InterfaceAlias": "Loopback Pseudo-Interface 1", "IPAddress": "127.0.0.1", "AddressState": "Preferred"},
            {"InterfaceIndex": 1, "InterfaceAlias": "Loopback Pseudo-Interface 1", "IPAddress": "::1", "AddressState": "Preferred"},
        ],
    )

    service = NetworkDiagnosticsService(
        platform_name="win32",
        collector=AsyncMock(return_value=sample),
    )
    report = await service.run_diagnostics()

    assert report.platform == "win32"
    assert report.platform_status == PlatformSupportStatus.SUPPORTED_WINDOWS
    assert report.shared_access_status == SharedAccessStatus.STOPPED
    assert report.candidate_lan_ipv4_addresses == ["192.168.1.20", "192.168.29.243"]
    assert report.recommended_lan_ipv4 == "192.168.1.20"

    by_name = {a.adapter_name: a for a in report.adapters}
    assert by_name["Ethernet"].adapter_type == AdapterType.ETHERNET
    assert by_name["Ethernet"].is_eligible_lan_candidate is True

    assert by_name["Wi-Fi"].adapter_type == AdapterType.WIFI
    assert by_name["Wi-Fi"].is_eligible_lan_candidate is True
    assert by_name["Wi-Fi"].has_apipa_ipv4 is False
    assert by_name["Wi-Fi"].has_ipv6_link_local is True
    assert "2405:201:c042:504f::10" in by_name["Wi-Fi"].ipv6_addresses
    assert "fe80::c39f:c80b:45b6:28e6" in by_name["Wi-Fi"].ipv6_addresses

    assert by_name["Secondary Ethernet"].connection_status == AdapterConnectionStatus.DISCONNECTED
    assert by_name["Secondary Ethernet"].has_apipa_ipv4 is True
    assert by_name["Secondary Ethernet"].has_ipv6_link_local is False
    assert by_name["Secondary Ethernet"].is_eligible_lan_candidate is False

    assert by_name["Wi-Fi Virtual Test"].adapter_type == AdapterType.VIRTUAL
    assert by_name["Wi-Fi Virtual Test"].is_virtual is True
    assert by_name["Wi-Fi Virtual Test"].has_apipa_ipv4 is False
    assert by_name["Wi-Fi Virtual Test"].is_eligible_lan_candidate is False

    assert by_name["APIPA Link"].has_apipa_ipv4 is True
    assert by_name["APIPA Link"].has_ipv6_link_local is False
    assert by_name["APIPA Link"].is_eligible_lan_candidate is False

    assert by_name["Loopback Pseudo-Interface 1"].adapter_type == AdapterType.LOOPBACK
    assert by_name["Loopback Pseudo-Interface 1"].is_loopback is True
    assert by_name["Loopback Pseudo-Interface 1"].is_eligible_lan_candidate is False

    assert all(p.status == PortAvailabilityStatus.AVAILABLE for p in report.port_53_diagnostics)
    assert report.warnings == []


async def test_port_53_udp_tcp_conflicts_wildcard_and_shared_access_running() -> None:
    """
    Covers scenarios 9, 10, 11, and 12:
    - UDP 53 bound to wildcard 0.0.0.0 -> `conflict`, `is_wildcard=True`, process metadata
    - TCP 53 bound to loopback 127.0.0.1 -> `occupied` (non-candidate), TCP :: -> `conflict`
    - SharedAccess running -> `running` with explicit warning and non-destructive remediation
    """
    sample = _snapshot(
        adapters=[
            {
                "Name": "Wi-Fi",
                "InterfaceDescription": "Intel(R) Wi-Fi 6E",
                "InterfaceIndex": 6,
                "Status": "Up",
                "MediaConnectionState": 1,
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": 9,
            }
        ],
        ips=[
            {"InterfaceIndex": 6, "InterfaceAlias": "Wi-Fi", "IPAddress": "192.168.29.243", "AddressState": 4}
        ],
        udp53={
            "ok": True,
            "entries": [
                {"LocalAddress": "0.0.0.0", "LocalPort": 53, "OwningProcess": 4120, "ProcessName": "svchost"}
            ],
            "error": None,
        },
        tcp53={
            "ok": True,
            "entries": [
                {"LocalAddress": "127.0.0.1", "LocalPort": 53, "OwningProcess": 9001, "ProcessName": "docker-proxy"},
                {"LocalAddress": "192.168.29.243", "LocalPort": 53, "OwningProcess": 9002, "ProcessName": "customdns"},
            ],
            "error": None,
        },
        shared_access={"ok": True, "status": 4, "start_type": "Manual", "error": None},
    )

    service = NetworkDiagnosticsService(
        platform_name="win32",
        collector=AsyncMock(return_value=sample),
    )
    report = await service.run_diagnostics()

    assert report.shared_access_status == SharedAccessStatus.RUNNING
    assert report.recommended_lan_ipv4 == "192.168.29.243"

    udp_entries = [p for p in report.port_53_diagnostics if p.protocol == "udp"]
    tcp_entries = [p for p in report.port_53_diagnostics if p.protocol == "tcp"]

    assert len(udp_entries) == 1
    assert udp_entries[0].status == PortAvailabilityStatus.CONFLICT
    assert udp_entries[0].is_wildcard is True
    assert udp_entries[0].affects_candidate_lan_ips is True
    assert udp_entries[0].process_id == 4120
    assert udp_entries[0].process_name == "svchost"

    assert len(tcp_entries) == 2
    assert tcp_entries[0].local_address == "127.0.0.1"
    assert tcp_entries[0].status == PortAvailabilityStatus.OCCUPIED
    assert tcp_entries[0].affects_candidate_lan_ips is False
    assert tcp_entries[1].local_address == "192.168.29.243"
    assert tcp_entries[1].status == PortAvailabilityStatus.CONFLICT
    assert tcp_entries[1].affects_candidate_lan_ips is True

    assert any("SharedAccess" in w for w in report.warnings)
    assert any("UDP port 53 conflict" in w for w in report.warnings)
    assert any("TCP port 53 conflict" in w for w in report.warnings)


async def test_no_eligible_lan_adapter_apipa_warning() -> None:
    """Covers scenario 19: zero eligible LAN adapters with APIPA produces clear warnings."""
    sample = _snapshot(
        adapters=[
            {
                "Name": "Ethernet",
                "InterfaceDescription": "Realtek PCIe GbE",
                "InterfaceIndex": 3,
                "Status": "Up",
                "MediaConnectionState": 1,
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": 14,
            }
        ],
        ips=[
            {"InterfaceIndex": 3, "InterfaceAlias": "Ethernet", "IPAddress": "169.254.22.11", "AddressState": 4}
        ],
    )
    service = NetworkDiagnosticsService(
        platform_name="win32",
        collector=AsyncMock(return_value=sample),
    )
    report = await service.run_diagnostics()

    assert report.candidate_lan_ipv4_addresses == []
    assert report.recommended_lan_ipv4 is None
    assert any("169.254.0.0/16" in w for w in report.warnings)
    assert any("No active physical Wi-Fi or Ethernet" in w for w in report.warnings)


async def test_permission_denied_missing_powershell_unknown_port_and_unsupported_os() -> None:
    """
    Covers scenarios 14, 15, 16, and 17:
    - Non-Windows OS returns `unsupported_platform` + `unknown` ports safely
    - FileNotFoundError (missing PowerShell) -> `inspection_error` + `unknown` ports
    - PermissionError -> `inspection_error` + `unknown` ports
    - TimeoutExpired -> `inspection_error` + `unknown` ports
    - Partial port permission failure -> NEVER reports `available`; sets `unknown`
    """
    # 15. Unsupported platform (Linux/Docker)
    linux_service = NetworkDiagnosticsService(platform_name="linux")
    linux_report = await linux_service.run_diagnostics()
    assert linux_report.platform == "linux"
    assert linux_report.platform_status == PlatformSupportStatus.UNSUPPORTED_PLATFORM
    assert linux_report.shared_access_status == SharedAccessStatus.UNKNOWN
    assert all(p.status == PortAvailabilityStatus.UNKNOWN for p in linux_report.port_53_diagnostics)

    # 16. Missing PowerShell binary
    missing_ps = NetworkDiagnosticsService(
        platform_name="win32",
        collector=AsyncMock(side_effect=FileNotFoundError("powershell.exe not found")),
    )
    missing_report = await missing_ps.run_diagnostics()
    assert missing_report.platform_status == PlatformSupportStatus.INSPECTION_ERROR
    assert all(p.status == PortAvailabilityStatus.UNKNOWN for p in missing_report.port_53_diagnostics)

    # 14. PermissionError during inspection
    perm_denied = NetworkDiagnosticsService(
        platform_name="win32",
        collector=AsyncMock(side_effect=PermissionError("Access denied")),
    )
    perm_report = await perm_denied.run_diagnostics()
    assert perm_report.platform_status == PlatformSupportStatus.INSPECTION_ERROR
    assert all(p.status == PortAvailabilityStatus.UNKNOWN for p in perm_report.port_53_diagnostics)

    # 17a. Subprocess timeout
    timed_out = NetworkDiagnosticsService(
        platform_name="win32",
        collector=AsyncMock(side_effect=subprocess.TimeoutExpired("powershell.exe", 10.0)),
    )
    timeout_report = await timed_out.run_diagnostics()
    assert timeout_report.platform_status == PlatformSupportStatus.INSPECTION_ERROR
    assert all(p.status == PortAvailabilityStatus.UNKNOWN for p in timeout_report.port_53_diagnostics)

    # 17b. Per-protocol CIM failure where UDP failed permission check while TCP succeeded
    partial_unknown = NetworkDiagnosticsService(
        platform_name="win32",
        collector=AsyncMock(
            return_value=_snapshot(
                udp53={"ok": False, "entries": [], "error": "Access denied querying UDP endpoints"},
                tcp53={"ok": True, "entries": [], "error": None},
            )
        ),
    )
    partial_report = await partial_unknown.run_diagnostics()
    udp_entry = next(p for p in partial_report.port_53_diagnostics if p.protocol == "udp")
    tcp_entry = next(p for p in partial_report.port_53_diagnostics if p.protocol == "tcp")
    assert udp_entry.status == PortAvailabilityStatus.UNKNOWN
    assert tcp_entry.status == PortAvailabilityStatus.AVAILABLE
    assert any("UDP port 53 status is unknown" in w for w in partial_report.warnings)


def test_powershell_collector_uses_safe_subprocess_without_shell_or_mutations() -> None:
    """Verify OS collector runs strictly fixed read-only command with shell=False and timeout."""
    fake_proc = MagicMock(
        returncode=0,
        stdout='{"adapters":[],"ips":[],"udp53":{"ok":true,"entries":[],"error":null},"tcp53":{"ok":true,"entries":[],"error":null},"shared_access":{"ok":true,"status":"Stopped","error":null}}',
        stderr="",
    )
    with patch("app.services.network_diagnostics_service.subprocess.run", return_value=fake_proc) as run_mock:
        result = _default_windows_powershell_collector("powershell.exe", 7.5)

    assert result["udp53"]["ok"] is True
    call_args, call_kwargs = run_mock.call_args
    argv = call_args[0]
    assert argv[0] == "powershell.exe"
    assert "-NoProfile" in argv and "-NonInteractive" in argv
    assert call_kwargs["shell"] is False
    assert call_kwargs["timeout"] == 7.5
    # Script must never disable services, mutate firewall, or touch adapter/DNS config.
    script_text = argv[-1].lower()
    for forbidden in ("stop-service", "set-service", "disable-", "new-netfirewallrule", "set-dnsclient", "remove-"):
        assert forbidden not in script_text


async def test_network_diagnostics_endpoint_auth_roles_success_and_sanitized_500() -> None:
    """
    Covers scenario 20:
    - Unauthenticated -> 401
    - Non-admin viewer -> 403
    - Admin -> 200 JSON matching NetworkDiagnosticsResponse, zero audit log calls
    - Unexpected error -> sanitized 500 without leaking raw exception details
    """
    transport = httpx.ASGITransport(app=app)
    app.dependency_overrides[get_db_session] = _override_mock_db

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            unauth = await client.get("/api/v1/network/diagnostics")
            assert unauth.status_code == 401

            app.dependency_overrides[get_current_user] = lambda: _make_user("viewer")
            forbidden = await client.get("/api/v1/network/diagnostics")
            assert forbidden.status_code == 403

        mock_service = MagicMock(spec=NetworkDiagnosticsService)
        mock_service.run_diagnostics = AsyncMock(
            return_value=NetworkDiagnosticsResponse(
                platform="win32",
                platform_status=PlatformSupportStatus.SUPPORTED_WINDOWS,
                adapters=[],
                candidate_lan_ipv4_addresses=["192.168.29.243"],
                recommended_lan_ipv4="192.168.29.243",
                port_53_diagnostics=[
                    PortDiagnosticInfo(protocol="udp", port=53, status=PortAvailabilityStatus.AVAILABLE),
                    PortDiagnosticInfo(protocol="tcp", port=53, status=PortAvailabilityStatus.AVAILABLE),
                ],
                shared_access_status=SharedAccessStatus.STOPPED,
                warnings=[],
                remediation_steps=[],
                checked_at=datetime(2026, 12, 1, 16, 30, tzinfo=timezone.utc),
            )
        )
        app.dependency_overrides[require_admin] = lambda: _make_user("admin")
        app.dependency_overrides[get_network_diagnostics_service] = lambda: mock_service

        with patch("app.repositories.audit_repo.record_audit_log", new=AsyncMock()) as audit_mock:
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                ok_res = await client.get("/api/v1/network/diagnostics")
            audit_mock.assert_not_awaited()

        assert ok_res.status_code == 200
        body = ok_res.json()
        assert body["platform"] == "win32"
        assert body["recommended_lan_ipv4"] == "192.168.29.243"
        assert body["shared_access_status"] == "stopped"

        # Unexpected exception must yield sanitized 500 without raw internal exception string
        mock_service.run_diagnostics = AsyncMock(
            side_effect=RuntimeError("internal-secret-os-traceback-token")
        )
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            err_res = await client.get("/api/v1/network/diagnostics")
        assert err_res.status_code == 500
        assert "internal-secret-os-traceback-token" not in err_res.text
    finally:
        app.dependency_overrides.clear()


async def test_split_link_local_flags_apipa_vs_ipv6_edge_cases() -> None:
    """
    Explicitly verifies separation of `has_apipa_ipv4` (169.254.0.0/16) and
    `has_ipv6_link_local` (fe80::/10) across cases A-E:
    A. Healthy Wi-Fi with 192.168.x.x + fe80:: remains eligible without APIPA flag.
    B. APIPA-only IPv4 adapter sets has_apipa_ipv4=True and is excluded.
    C. Healthy IPv4 + APIPA IPv4 combo keeps healthy IPv4 eligible and excludes APIPA.
    D. IPv6 link-local only sets has_ipv6_link_local=True without APIPA or eligibility.
    E. Multiple IPv4 and IPv6 addresses are normalized, deduplicated, and filtered accurately.
    """
    # A. Healthy Wi-Fi with 192.168.x.x + fe80::
    wifi_sample = _snapshot(
        adapters=[
            {
                "Name": "Wi-Fi",
                "InterfaceDescription": "Intel(R) Wi-Fi 6E AX211 160MHz",
                "InterfaceIndex": 6,
                "Status": "Up",
                "MediaConnectionState": "Connected",
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": "Native802_11",
            }
        ],
        ips=[
            {"InterfaceIndex": 6, "InterfaceAlias": "Wi-Fi", "IPAddress": "192.168.29.243", "AddressState": "Preferred"},
            {"InterfaceIndex": 6, "InterfaceAlias": "Wi-Fi", "IPAddress": "fe80::c39f:c80b:45b6:28e6%6", "AddressState": "Preferred"},
        ],
    )
    wifi_report = await NetworkDiagnosticsService(
        platform_name="win32", collector=AsyncMock(return_value=wifi_sample)
    ).run_diagnostics()
    wifi_nic = wifi_report.adapters[0]
    assert wifi_nic.has_apipa_ipv4 is False
    assert wifi_nic.has_ipv6_link_local is True
    assert wifi_nic.is_eligible_lan_candidate is True
    assert wifi_report.candidate_lan_ipv4_addresses == ["192.168.29.243"]
    assert wifi_report.recommended_lan_ipv4 == "192.168.29.243"

    # B. APIPA-only IPv4 adapter
    apipa_only_sample = _snapshot(
        adapters=[
            {
                "Name": "Ethernet",
                "InterfaceDescription": "Realtek PCIe GbE",
                "InterfaceIndex": 3,
                "Status": "Up",
                "MediaConnectionState": 1,
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": 14,
            }
        ],
        ips=[
            {"InterfaceIndex": 3, "InterfaceAlias": "Ethernet", "IPAddress": "169.254.44.10", "AddressState": 4}
        ],
    )
    apipa_report = await NetworkDiagnosticsService(
        platform_name="win32", collector=AsyncMock(return_value=apipa_only_sample)
    ).run_diagnostics()
    apipa_nic = apipa_report.adapters[0]
    assert apipa_nic.has_apipa_ipv4 is True
    assert apipa_nic.has_ipv6_link_local is False
    assert apipa_nic.is_eligible_lan_candidate is False
    assert apipa_report.candidate_lan_ipv4_addresses == []
    assert any("169.254.0.0/16" in w for w in apipa_report.warnings)

    # C. Healthy IPv4 + APIPA IPv4 combination on the same physical NIC
    combo_sample = _snapshot(
        adapters=[
            {
                "Name": "Ethernet",
                "InterfaceDescription": "Realtek PCIe GbE",
                "InterfaceIndex": 3,
                "Status": "Up",
                "MediaConnectionState": 1,
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": 14,
            }
        ],
        ips=[
            {"InterfaceIndex": 3, "InterfaceAlias": "Ethernet", "IPAddress": "169.254.5.5", "AddressState": "Preferred"},
            {"InterfaceIndex": 3, "InterfaceAlias": "Ethernet", "IPAddress": "192.168.10.50", "AddressState": "Preferred"},
        ],
    )
    combo_report = await NetworkDiagnosticsService(
        platform_name="win32", collector=AsyncMock(return_value=combo_sample)
    ).run_diagnostics()
    combo_nic = combo_report.adapters[0]
    assert combo_nic.ipv4_addresses == ["169.254.5.5", "192.168.10.50"]
    assert combo_nic.has_apipa_ipv4 is True
    assert combo_nic.has_ipv6_link_local is False
    assert combo_nic.is_eligible_lan_candidate is True
    assert combo_report.candidate_lan_ipv4_addresses == ["192.168.10.50"]
    assert combo_report.recommended_lan_ipv4 == "192.168.10.50"

    # D. IPv6 link-local only (no IPv4 assigned)
    ipv6_ll_sample = _snapshot(
        adapters=[
            {
                "Name": "Wi-Fi",
                "InterfaceDescription": "Intel(R) Wi-Fi 6E",
                "InterfaceIndex": 6,
                "Status": "Up",
                "MediaConnectionState": 1,
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": 9,
            }
        ],
        ips=[
            {"InterfaceIndex": 6, "InterfaceAlias": "Wi-Fi", "IPAddress": "fe80::1234%6", "AddressState": "Preferred"},
        ],
    )
    ipv6_ll_report = await NetworkDiagnosticsService(
        platform_name="win32", collector=AsyncMock(return_value=ipv6_ll_sample)
    ).run_diagnostics()
    ipv6_ll_nic = ipv6_ll_report.adapters[0]
    assert ipv6_ll_nic.has_apipa_ipv4 is False
    assert ipv6_ll_nic.has_ipv6_link_local is True
    assert ipv6_ll_nic.is_eligible_lan_candidate is False
    assert ipv6_ll_report.candidate_lan_ipv4_addresses == []
    assert not any("169.254.0.0/16" in w for w in ipv6_ll_report.warnings)

    # E. Multiple IPv4 and IPv6 addresses (including duplicates, unusable Tentative IPv4, APIPA, and fe80::)
    multi_sample = _snapshot(
        adapters=[
            {
                "Name": "Ethernet",
                "InterfaceDescription": "Intel(R) I225-V",
                "InterfaceIndex": 4,
                "Status": "Up",
                "MediaConnectionState": 1,
                "HardwareInterface": True,
                "Virtual": False,
                "NdisPhysicalMedium": 14,
            }
        ],
        ips=[
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "192.168.1.20", "AddressState": "Preferred"},
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "10.0.0.15", "AddressState": "Preferred"},
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "192.168.1.20", "AddressState": "Preferred"},
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "192.168.1.99", "AddressState": "Tentative"},
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "169.254.7.8", "AddressState": "Preferred"},
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "fe80::aa:bb%4", "AddressState": "Preferred"},
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "2405:201::1", "AddressState": "Preferred"},
            {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet", "IPAddress": "fd00::5", "AddressState": "Preferred"},
        ],
    )
    multi_report = await NetworkDiagnosticsService(
        platform_name="win32", collector=AsyncMock(return_value=multi_sample)
    ).run_diagnostics()
    multi_nic = multi_report.adapters[0]
    assert multi_nic.ipv4_addresses == ["192.168.1.20", "10.0.0.15", "192.168.1.99", "169.254.7.8"]
    assert multi_nic.ipv6_addresses == ["fe80::aa:bb", "2405:201::1", "fd00::5"]
    assert multi_nic.has_apipa_ipv4 is True
    assert multi_nic.has_ipv6_link_local is True
    assert multi_nic.is_eligible_lan_candidate is True
    assert multi_report.candidate_lan_ipv4_addresses == ["192.168.1.20", "10.0.0.15"]
