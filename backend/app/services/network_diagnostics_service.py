"""
Read-only Windows Network Adapter and Port 53 Preflight Diagnostics Service.

Inspects host network adapters, IPv4/IPv6 assignments, APIPA link-local states,
UDP/TCP port 53 availability, and the Windows `SharedAccess` (ICS) service state
without modifying any system, firewall, service, or router settings.
"""

import asyncio
from datetime import datetime, timezone
import ipaddress
import json
import logging
import subprocess
import sys
from typing import Any, Awaitable, Callable, Dict, List, Literal, Optional, Sequence, Tuple

from app.schemas.network import (
    AdapterConnectionStatus,
    AdapterType,
    NetworkAdapterInfo,
    NetworkDiagnosticsResponse,
    PlatformSupportStatus,
    PortAvailabilityStatus,
    PortDiagnosticInfo,
    SharedAccessStatus,
)

logger = logging.getLogger(__name__)

# IPv4 Automatic Private IP Addressing range assigned when DHCP fails on Windows.
_APIPA_IPV4_NETWORK = ipaddress.IPv4Network("169.254.0.0/16")

# Keywords indicating virtual, VPN, hypervisor, container, or loopback interfaces
# even if Windows or a driver names the adapter "Wi-Fi" or "Ethernet".
_VIRTUAL_ADAPTER_KEYWORDS = (
    "virtual",
    "wi-fi direct",
    "hyper-v",
    "vethernet",
    "wsl",
    "docker",
    "vmware",
    "virtualbox",
    "vbox",
    "tap-",
    "tap ",
    "tun ",
    "wireguard",
    "tailscale",
    "zerotier",
    "openvpn",
    "nordlynx",
    "teredo",
    "isatap",
    "6to4",
    "miniport",
    "km-test",
)

# Wildcard addresses listen across every IPv4 or IPv6 interface simultaneously.
_WILDCARD_ADDRESSES = frozenset({"0.0.0.0", "::", "*", "[::]"})

# Windows AddressState values from MSFT_NetIPAddress that cannot safely host LAN DNS.
_UNUSABLE_ADDRESS_STATES = frozenset(
    {"tentative", "1", "duplicate", "2", "deprecated", "3", "invalid", "0"}
)

# Fixed, read-only PowerShell script (zero user input interpolation).
# Uses Windows NetAdapter, NetTCPIP, and ServiceController APIs and distinguishes
# an empty port query (`ObjectNotFound`) from permission or CIM errors (`unknown`).
_WINDOWS_DIAGNOSTIC_SCRIPT = r"""
$adaptersOk = $true
$adaptersErr = $null
$adapters = @()
$ips = @()

try {
    # Step 1 (What/Why): Query all assigned IPv4 and IPv6 addresses first so LANShield
    # can match hidden interfaces (such as Loopback Pseudo-Interface) carrying IPs.
    # `[string]` casts avoid PowerShell serializing enum integers inconsistently across versions.
    $ips = @(Get-NetIPAddress -ErrorAction Stop | Select-Object `
        InterfaceIndex, `
        InterfaceAlias, `
        AddressFamily, `
        IPAddress, `
        @{n='PrefixOrigin';e={[string]$_.PrefixOrigin}}, `
        @{n='AddressState';e={[string]$_.AddressState}})
    # Step 2 (How): Collect visible adapter IDs and IP-bearing interface IDs so
    # `Get-NetAdapter -IncludeHidden` keeps loopback/tunnel NICs with active IPs while
    # filtering out hundreds of unused Windows pseudo-miniport devices.
    $visibleIds = @(Get-NetAdapter -ErrorAction Stop | ForEach-Object { $_.InterfaceIndex })
    $ipIds = @($ips | ForEach-Object { $_.InterfaceIndex })
    $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
        Where-Object { ($visibleIds -contains $_.InterfaceIndex) -or ($ipIds -contains $_.InterfaceIndex) } |
        Select-Object `
            Name, `
            InterfaceDescription, `
            InterfaceIndex, `
            @{n='Status';e={[string]$_.Status}}, `
            @{n='MediaConnectionState';e={[string]$_.MediaConnectionState}}, `
            HardwareInterface, `
            Virtual, `
            @{n='NdisPhysicalMedium';e={[string]$_.NdisPhysicalMedium}})
} catch {
    # Mark adapter inspection failed so Python warns operators instead of showing empty NICs silently.
    $adaptersOk = $false
    $adaptersErr = $_.Exception.Message
}

$udpOk = $true
$udpErr = $null
$udpRows = @()
try {
    # Step 3 (What/Why): Query bound UDP port 53 sockets independently from TCP.
    # PowerShell throws `ObjectNotFound` when zero UDP sockets use port 53; wrapping in
    # `@(...)` ensures a single bound socket still serializes as a JSON array.
    $udpRows = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction Stop | Select-Object `
        LocalAddress, `
        LocalPort, `
        OwningProcess, `
        @{n='ProcessName';e={
            # Resolving SYSTEM/elevated process names can raise PermissionDenied; degrade to $null safely.
            try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { $null }
        }})
} catch {
    # Distinguish "no listener" (ObjectNotFound -> keep $udpOk=$true) from permission/CIM errors
    # (`$udpOk=$false`) so LANShield never falsely reports UDP 53 as available when inspection failed.
    if ($_.CategoryInfo.Category -ne 'ObjectNotFound') {
        $udpOk = $false
        $udpErr = $_.Exception.Message
    }
}

$tcpOk = $true
$tcpErr = $null
$tcpRows = @()
try {
    # Step 4 (What/Why): Inspect TCP port 53 sockets in the `Listen` state only so
    # outbound client queries (`Established`/`TimeWait`) are not mistaken for DNS servers.
    $tcpRows = @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction Stop | Select-Object `
        LocalAddress, `
        LocalPort, `
        OwningProcess, `
        @{n='ProcessName';e={
            try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { $null }
        }})
} catch {
    # Treat non-ObjectNotFound failures as unknown rather than available for safe preflight behavior.
    if ($_.CategoryInfo.Category -ne 'ObjectNotFound') {
        $tcpOk = $false
        $tcpErr = $_.Exception.Message
    }
}

$saOk = $true
$saStatus = 'not_installed'
$saStartType = $null
$saErr = $null
try {
    # Step 5 (What/Why): Read Windows `SharedAccess` (Internet Connection Sharing / Mobile Hotspot)
    # status read-only so LANShield can warn about potential ICS port 53 reservation without stopping services.
    $sa = Get-Service -Name 'SharedAccess' -ErrorAction Stop
    $saStatus = [string]$sa.Status
    $saStartType = [string]$sa.StartType
} catch {
    # Preserve `not_installed` when SharedAccess does not exist; use `unknown` on access/WMI failures.
    if ($_.CategoryInfo.Category -ne 'ObjectNotFound') {
        $saOk = $false
        $saStatus = 'unknown'
        $saErr = $_.Exception.Message
    }
}

# Step 6 (How LANShield uses it): Emit one compact JSON payload for Python to parse and classify.
[pscustomobject]@{
    adapters_ok = $adaptersOk
    adapters_error = $adaptersErr
    adapters = $adapters
    ips = $ips
    udp53 = [pscustomobject]@{ ok = $udpOk; entries = $udpRows; error = $udpErr }
    tcp53 = [pscustomobject]@{ ok = $tcpOk; entries = $tcpRows; error = $tcpErr }
    shared_access = [pscustomobject]@{ ok = $saOk; status = $saStatus; start_type = $saStartType; error = $saErr }
} | ConvertTo-Json -Depth 5 -Compress
""".strip()

# Type alias for injectable async/sync OS collector used during testing.
WindowsSnapshotCollector = Callable[[], Awaitable[Dict[str, Any]]]


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _ensure_list(value: Any) -> List[Dict[str, Any]]:
    """
    Normalize PowerShell JSON objects or arrays into a Python list of dicts.

    Note: In older PowerShell / single-item pipelines, ConvertTo-Json can emit a
    single JSON object instead of a 1-element array unless wrapped in `@(...)`.
    """
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def _normalize_text(value: Any) -> str:
    """Convert arbitrary scalar metadata into a trimmed string safely."""
    if value is None:
        return ""
    return str(value).strip()


def _parse_optional_bool(value: Any) -> Optional[bool]:
    """Parse boolean adapter flags cleanly without misinterpreting strings."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _strip_ipv6_zone(raw_ip: str) -> str:
    """Remove Windows IPv6 interface scope suffixes such as `%6` before parsing."""
    return raw_ip.split("%", 1)[0].strip()


def _map_connection_status(
    raw_status: Any,
    raw_media_state: Any,
) -> AdapterConnectionStatus:
    """Translate Windows NetAdapter Status and MediaConnectionState into an enum."""
    status_norm = _normalize_text(raw_status).lower()
    media_norm = _normalize_text(raw_media_state).lower()

    if status_norm == "up" or media_norm in ("connected", "1"):
        return AdapterConnectionStatus.UP
    if status_norm in ("disconnected", "disabled", "not present") or media_norm in (
        "disconnected",
        "2",
    ):
        return AdapterConnectionStatus.DISCONNECTED
    return AdapterConnectionStatus.UNKNOWN


def _map_shared_access_status(raw_status: Any) -> SharedAccessStatus:
    """Translate Windows ServiceControllerStatus values (string or int) cleanly."""
    normalized = _normalize_text(raw_status).lower()
    mapping = {
        "running": SharedAccessStatus.RUNNING,
        "4": SharedAccessStatus.RUNNING,
        "stopped": SharedAccessStatus.STOPPED,
        "1": SharedAccessStatus.STOPPED,
        "startpending": SharedAccessStatus.START_PENDING,
        "start_pending": SharedAccessStatus.START_PENDING,
        "2": SharedAccessStatus.START_PENDING,
        "stoppending": SharedAccessStatus.STOP_PENDING,
        "stop_pending": SharedAccessStatus.STOP_PENDING,
        "3": SharedAccessStatus.STOP_PENDING,
        "paused": SharedAccessStatus.PAUSED,
        "7": SharedAccessStatus.PAUSED,
        "not_installed": SharedAccessStatus.NOT_INSTALLED,
    }
    return mapping.get(normalized, SharedAccessStatus.UNKNOWN)


def _classify_adapter(
    name: str,
    description: str,
    interface_index: Optional[int],
    hardware_interface: Optional[bool],
    virtual_flag: Optional[bool],
    ndis_medium: str,
    ipv4_list: Sequence[str],
    ipv6_list: Sequence[str],
) -> Tuple[AdapterType, bool, bool]:
    """
    Classify an interface as physical Wi-Fi, physical Ethernet, loopback, virtual, or other.

    Never relies solely on friendly adapter names like "Wi-Fi": verifies Windows
    `HardwareInterface`, `Virtual`, `NdisPhysicalMedium`, and driver descriptions
    so virtual/VPN interfaces cannot masquerade as physical LAN NICs.
    """
    combined = f"{name} {description}".lower()
    medium_norm = ndis_medium.strip().lower()

    # Check explicit loopback index, name, or addresses (`127.0.0.1` / `::1`).
    has_loopback_ip = any(
        ip.startswith("127.") or ip == "::1" for ip in (*ipv4_list, *ipv6_list)
    )
    if interface_index == 1 or "loopback" in combined or (
        has_loopback_ip and not any(not ip.startswith("127.") for ip in ipv4_list)
    ):
        return AdapterType.LOOPBACK, True, False

    # Flag virtual interfaces from OS flags OR well-known virtual/VPN driver signatures.
    has_virtual_keyword = any(kw in combined for kw in _VIRTUAL_ADAPTER_KEYWORDS)
    if virtual_flag is True or hardware_interface is False or has_virtual_keyword:
        return AdapterType.VIRTUAL, False, True

    # Identify physical Wi-Fi via NDIS 802.11 medium (`9` or `Native802_11`) or NIC text.
    if (
        medium_norm in ("9", "native802_11", "802.11")
        or "wi-fi" in combined
        or "wifi" in combined
        or "wireless" in combined
        or "wlan" in combined
        or "802.11" in combined
    ):
        return AdapterType.WIFI, False, False

    # Identify physical Ethernet via NDIS 802.3 medium (`14` or `802_3`) or NIC text.
    if (
        medium_norm in ("14", "802_3")
        or "ethernet" in combined
        or "gbe" in combined
        or "gigabit" in combined
        or "pcie" in combined
        or "lan" in combined
    ):
        return AdapterType.ETHERNET, False, False

    return AdapterType.OTHER, False, False


def _evaluate_interface_ips(
    ip_rows: Sequence[Dict[str, Any]],
) -> Tuple[List[str], List[str], List[str], bool, bool]:
    """
    Extract normalized IPv4/IPv6 addresses, usable LAN IPv4s, APIPA state, and IPv6 link-local state.

    Separates IPv4 APIPA (`169.254.0.0/16`, a DHCP failure signal) from IPv6
    link-local (`fe80::/10`, normal on every dual-stack Windows NIC) so healthy
    Wi-Fi/Ethernet adapters are never misclassified as having a link-local error.

    Returns:
        (ipv4_addresses, ipv6_addresses, usable_non_apipa_ipv4s, has_apipa_ipv4, has_ipv6_link_local)
    """
    ipv4_all: List[str] = []
    ipv6_all: List[str] = []
    usable_ipv4: List[str] = []
    has_apipa_ipv4 = False
    has_ipv6_link_local = False

    for row in ip_rows:
        # Read raw address string and ignore empty OS rows defensively.
        raw_ip = _normalize_text(row.get("IPAddress"))
        if not raw_ip:
            continue

        # Strip Windows IPv6 scope IDs (e.g. `fe80::1%6`) before ipaddress parsing
        # because Python's `ipaddress.ip_address()` treats `%zone` differently/fails on older shapes.
        clean_ip = _strip_ipv6_zone(raw_ip)
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
        except ValueError:
            # Skip unparseable OS artifacts safely so malformed entries do not crash diagnostics.
            continue

        # Filter Windows AddressState (`Tentative`, `Duplicate`, `Deprecated`, `Invalid`)
        # using a single exclusion check so preferred or unlabelled OS states remain usable.
        state_norm = _normalize_text(row.get("AddressState")).lower()
        is_usable_state = state_norm not in _UNUSABLE_ADDRESS_STATES

        if ip_obj.version == 4:
            ip_str = str(ip_obj)
            # Preserve first-seen address order while deduplicating repeated OS entries.
            if ip_str not in ipv4_all:
                ipv4_all.append(ip_str)

            # Identify IPv4 APIPA (169.254.0.0/16): set `has_apipa_ipv4` and skip
            # adding it to `usable_ipv4`, because APIPA addresses cannot route LAN DNS.
            # Any healthy LAN IPv4 on the same adapter continues to be evaluated below.
            if ip_obj in _APIPA_IPV4_NETWORK:
                has_apipa_ipv4 = True
                continue

            # Only non-loopback, non-unspecified, non-multicast, preferred IPv4s can host LAN DNS.
            if (
                not ip_obj.is_loopback
                and not ip_obj.is_unspecified
                and not ip_obj.is_multicast
                and is_usable_state
                and ip_str not in usable_ipv4
            ):
                usable_ipv4.append(ip_str)
        else:
            ip_str = str(ip_obj)
            if ip_str not in ipv6_all:
                ipv6_all.append(ip_str)
            # Track IPv6 link-local (`fe80::/10`) independently; it is normal on dual-stack NICs
            # and must never set `has_apipa_ipv4` or disqualify healthy IPv4 LAN candidates.
            if ip_obj.is_link_local:
                has_ipv6_link_local = True

    return ipv4_all, ipv6_all, usable_ipv4, has_apipa_ipv4, has_ipv6_link_local


def _build_port_diagnostics(
    protocol: Literal["udp", "tcp"],
    probe_data: Any,
    candidate_lan_ips: Sequence[str],
) -> List[PortDiagnosticInfo]:
    """
    Interpret a UDP or TCP port 53 probe payload into structured `PortDiagnosticInfo`.

    Never reports `available` unless the OS probe explicitly succeeded (`ok=True`).
    """
    # Fail safe first: if the collector flagged `ok != True` (e.g. CIM error or denied permission),
    # emit `unknown` instead of assuming port 53 is free for LANShield's DNS engine.
    if not isinstance(probe_data, dict) or probe_data.get("ok") is not True:
        raw_error = (
            _normalize_text(probe_data.get("error"))
            if isinstance(probe_data, dict)
            else ""
        )
        detail = raw_error or (
            f"Could not reliably inspect {protocol.upper()} port 53 state on this host."
        )
        return [
            PortDiagnosticInfo(
                protocol=protocol,
                port=53,
                status=PortAvailabilityStatus.UNKNOWN,
                detail=detail,
            )
        ]

    # When `ok=True` and the socket list is empty, no listener holds port 53 for this protocol.
    entries = _ensure_list(probe_data.get("entries"))
    if not entries:
        return [
            PortDiagnosticInfo(
                protocol=protocol,
                port=53,
                status=PortAvailabilityStatus.AVAILABLE,
                detail=f"No process is listening on {protocol.upper()} port 53.",
            )
        ]

    candidate_set = set(candidate_lan_ips)
    diagnostics: List[PortDiagnosticInfo] = []
    # Evaluate every socket row independently because Windows can bind 127.0.0.1 and 0.0.0.0 simultaneously.
    for entry in entries:
        raw_addr = _normalize_text(entry.get("LocalAddress"))
        # Strip IPv6 zone suffixes (`::%0` / `fe80::1%6`) before matching wildcard/LAN IPs.
        clean_addr = _strip_ipv6_zone(raw_addr) if raw_addr else None
        # Wildcard addresses (`0.0.0.0`, `::`, `*`, `[::]`) claim port 53 across every NIC.
        is_wildcard = clean_addr in _WILDCARD_ADDRESSES if clean_addr else False

        # Wildcard bindings or direct candidate-LAN IP bindings block LAN DNS hosting (`conflict`);
        # isolated bindings (like `127.0.0.1` only) are flagged `occupied` without blocking LAN IP binding.
        affects_candidates = is_wildcard or (
            clean_addr is not None and clean_addr in candidate_set
        )
        port_status = (
            PortAvailabilityStatus.CONFLICT
            if affects_candidates
            else PortAvailabilityStatus.OCCUPIED
        )

        # Reject booleans (`isinstance(True, int)` is True in Python) and negative sentinel PIDs.
        raw_pid = entry.get("OwningProcess")
        parsed_pid: Optional[int] = (
            int(raw_pid)
            if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid >= 0
            else None
        )
        raw_proc = _normalize_text(entry.get("ProcessName")) or None

        # Format diagnostic explanation used directly by UI cards and remediation checks.
        if is_wildcard:
            detail = (
                f"{protocol.upper()} port 53 is bound to wildcard {clean_addr}, "
                "which blocks binding LAN DNS on host interfaces."
            )
        elif affects_candidates:
            detail = (
                f"{protocol.upper()} port 53 is already bound on candidate LAN IP {clean_addr}."
            )
        else:
            detail = (
                f"{protocol.upper()} port 53 is bound on {clean_addr or 'unknown address'} "
                "(outside active physical LAN candidate IPs)."
            )

        diagnostics.append(
            PortDiagnosticInfo(
                protocol=protocol,
                port=53,
                status=port_status,
                local_address=clean_addr,
                is_wildcard=is_wildcard,
                affects_candidate_lan_ips=affects_candidates,
                process_id=parsed_pid,
                process_name=raw_proc,
                detail=detail,
            )
        )

    return diagnostics


def _default_windows_powershell_collector(
    powershell_executable: str,
    timeout_seconds: float,
) -> Dict[str, Any]:
    """
    Execute the fixed read-only diagnostic script via `powershell.exe` without `shell=True`.

    Runs in a worker thread via `asyncio.to_thread` so FastAPI's event loop stays responsive.
    """
    # Use a direct argv list + `shell=False` to eliminate shell injection vectors, pass
    # `-NoProfile -NonInteractive` for deterministic startup, and enforce a strict timeout
    # so hung Windows CIM/WMI providers never stall backend workers indefinitely.
    completed = subprocess.run(
        [
            powershell_executable,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _WINDOWS_DIAGNOSTIC_SCRIPT,
        ],
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    # Surface non-zero PowerShell exit codes cleanly so `run_diagnostics` maps them to `inspection_error`.
    if completed.returncode != 0:
        err_snippet = (completed.stderr or "").strip() or f"exit code {completed.returncode}"
        raise RuntimeError(f"Windows diagnostic query failed: {err_snippet}")

    # Validate non-empty JSON object output before returning parsed snapshot data to callers.
    raw_output = (completed.stdout or "").strip()
    if not raw_output:
        raise ValueError("Windows diagnostic query returned empty output.")

    parsed = json.loads(raw_output)
    if not isinstance(parsed, dict):
        raise ValueError("Windows diagnostic query returned unexpected JSON shape.")
    return parsed


class NetworkDiagnosticsService:
    """
    Executes read-only Windows network adapter, port 53, and SharedAccess diagnostics.
    """

    def __init__(
        self,
        platform_name: Optional[str] = None,
        collector: Optional[WindowsSnapshotCollector] = None,
        powershell_executable: str = "powershell.exe",
        timeout_seconds: float = 10.0,
    ) -> None:
        """
        Initialize the diagnostics service.

        Args:
            platform_name: Override `sys.platform` for cross-platform unit tests.
            collector: Optional async OS snapshot collector for mocked tests.
            powershell_executable: Fixed PowerShell binary name/path used on Windows.
            timeout_seconds: Bounded execution timeout for OS inspection subprocesses.
        """
        self._platform = platform_name if platform_name is not None else sys.platform
        self._collector = collector
        self._powershell_executable = powershell_executable
        self._timeout_seconds = max(1.0, timeout_seconds)

    async def _collect_windows_snapshot(self) -> Dict[str, Any]:
        """Collect raw adapter/port/service state via injected collector or worker thread."""
        if self._collector is not None:
            return await self._collector()
        # Run synchronous `subprocess.run` on a background thread via `asyncio.to_thread`
        # so waiting on PowerShell/CIM never freezes FastAPI's async event loop.
        return await asyncio.to_thread(
            _default_windows_powershell_collector,
            self._powershell_executable,
            self._timeout_seconds,
        )

    def _build_unsupported_platform_response(self) -> NetworkDiagnosticsResponse:
        """Return safe partial fallback diagnostics on Linux, macOS, or Docker hosts."""
        return NetworkDiagnosticsResponse(
            platform=self._platform,
            platform_status=PlatformSupportStatus.UNSUPPORTED_PLATFORM,
            adapters=[],
            candidate_lan_ipv4_addresses=[],
            recommended_lan_ipv4=None,
            port_53_diagnostics=[
                PortDiagnosticInfo(
                    protocol="udp",
                    port=53,
                    status=PortAvailabilityStatus.UNKNOWN,
                    detail="Windows UDP port 53 diagnostics require a native Windows host.",
                ),
                PortDiagnosticInfo(
                    protocol="tcp",
                    port=53,
                    status=PortAvailabilityStatus.UNKNOWN,
                    detail="Windows TCP port 53 diagnostics require a native Windows host.",
                ),
            ],
            shared_access_status=SharedAccessStatus.UNKNOWN,
            warnings=[
                f"Host platform '{self._platform}' is not Windows; native Windows adapter and SharedAccess checks were skipped."
            ],
            remediation_steps=[
                "Run LANShield natively on a Windows 10 or Windows 11 host to inspect physical LAN adapters and port 53 readiness."
            ],
            checked_at=_utc_now(),
        )

    def _build_inspection_error_response(self, reason: str) -> NetworkDiagnosticsResponse:
        """
        Return explicit unknown port/service states when OS inspection fails safely.

        Never claims port 53 is available when PowerShell is missing, timed out,
        or raised a permission error.
        """
        return NetworkDiagnosticsResponse(
            platform=self._platform,
            platform_status=PlatformSupportStatus.INSPECTION_ERROR,
            adapters=[],
            candidate_lan_ipv4_addresses=[],
            recommended_lan_ipv4=None,
            port_53_diagnostics=[
                PortDiagnosticInfo(
                    protocol="udp",
                    port=53,
                    status=PortAvailabilityStatus.UNKNOWN,
                    detail=reason,
                ),
                PortDiagnosticInfo(
                    protocol="tcp",
                    port=53,
                    status=PortAvailabilityStatus.UNKNOWN,
                    detail=reason,
                ),
            ],
            shared_access_status=SharedAccessStatus.UNKNOWN,
            warnings=[reason],
            remediation_steps=[
                "Ensure Windows PowerShell (`powershell.exe`) and Windows NetTCPIP/NetAdapter modules are accessible with sufficient read permissions."
            ],
            checked_at=_utc_now(),
        )

    async def run_diagnostics(self) -> NetworkDiagnosticsResponse:
        """
        Perform read-only Windows host diagnostics and return structured findings.

        Never modifies Windows services, firewall rules, network adapters, or
        router settings, and never binds port 53.
        """
        # Enforce OS gate first: Linux/macOS/Docker containers cannot run PowerShell NetAdapter
        # checks, so they receive structured `unsupported_platform` fallback data cleanly.
        if self._platform != "win32":
            return self._build_unsupported_platform_response()

        # Collect OS state safely; translate missing binaries, permission failures,
        # timeouts, or malformed JSON into explicit `inspection_error` responses (`unknown` ports)
        # instead of crashing the endpoint or falsely claiming port 53 is free.
        try:
            snapshot = await self._collect_windows_snapshot()
        except FileNotFoundError:
            logger.warning("Windows diagnostics failed: PowerShell binary not found.")
            return self._build_inspection_error_response(
                "Windows PowerShell inspection utility could not be found."
            )
        except PermissionError:
            logger.warning("Windows diagnostics failed: permission denied inspecting OS state.")
            return self._build_inspection_error_response(
                "Permission denied while inspecting Windows network adapters or port 53."
            )
        except subprocess.TimeoutExpired:
            logger.warning("Windows diagnostics timed out after %.1fs.", self._timeout_seconds)
            return self._build_inspection_error_response(
                "Windows network inspection timed out before completing."
            )
        except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
            logger.warning("Windows diagnostics error (%s): %s", type(exc).__name__, exc)
            return self._build_inspection_error_response(
                "Windows network inspection could not complete cleanly."
            )

        if not isinstance(snapshot, dict):
            return self._build_inspection_error_response(
                "Windows network inspection returned an invalid snapshot format."
            )

        raw_adapters = _ensure_list(snapshot.get("adapters"))
        raw_ips = _ensure_list(snapshot.get("ips"))

        # Pre-index IP rows by `InterfaceIndex` (and `InterfaceAlias` as fallback) so each
        # adapter matches its IPv4/IPv6 addresses in O(1) without repeated nested scans.
        ips_by_index: Dict[int, List[Dict[str, Any]]] = {}
        ips_by_alias: Dict[str, List[Dict[str, Any]]] = {}
        for ip_row in raw_ips:
            raw_idx = ip_row.get("InterfaceIndex")
            if isinstance(raw_idx, int) and not isinstance(raw_idx, bool):
                ips_by_index.setdefault(raw_idx, []).append(ip_row)
            alias = _normalize_text(ip_row.get("InterfaceAlias"))
            if alias:
                ips_by_alias.setdefault(alias, []).append(ip_row)

        seen_indexes: set[int] = set()
        seen_names: set[str] = set()
        adapters: List[NetworkAdapterInfo] = []
        candidate_lan_ips: List[str] = []
        ethernet_candidates: List[str] = []
        wifi_candidates: List[str] = []
        any_apipa_ipv4 = False

        # Process explicit NetAdapter records first because they carry hardware verification flags
        # (`HardwareInterface`, `Virtual`, `NdisPhysicalMedium`) required to reject virtual NICs.
        for raw_adapter in raw_adapters:
            name = _normalize_text(raw_adapter.get("Name")) or "Unknown Adapter"
            description = (
                _normalize_text(raw_adapter.get("InterfaceDescription")) or name
            )
            raw_idx = raw_adapter.get("InterfaceIndex")
            idx: Optional[int] = (
                int(raw_idx)
                if isinstance(raw_idx, int) and not isinstance(raw_idx, bool)
                else None
            )

            matched_ip_rows = (
                ips_by_index.get(idx, []) if idx is not None else ips_by_alias.get(name, [])
            )
            (
                ipv4_list,
                ipv6_list,
                usable_ipv4,
                adapter_has_apipa,
                adapter_has_ipv6_link_local,
            ) = _evaluate_interface_ips(matched_ip_rows)
            # Track host-wide APIPA so missing-LAN warnings can pinpoint DHCP failures accurately.
            if adapter_has_apipa:
                any_apipa_ipv4 = True

            conn_status = _map_connection_status(
                raw_adapter.get("Status"), raw_adapter.get("MediaConnectionState")
            )
            adapter_type, is_loopback, is_virtual = _classify_adapter(
                name=name,
                description=description,
                interface_index=idx,
                hardware_interface=_parse_optional_bool(raw_adapter.get("HardwareInterface")),
                virtual_flag=_parse_optional_bool(raw_adapter.get("Virtual")),
                ndis_medium=_normalize_text(raw_adapter.get("NdisPhysicalMedium")),
                ipv4_list=ipv4_list,
                ipv6_list=ipv6_list,
            )

            # An interface can serve LAN DNS only if its link is Up, hardware-backed,
            # non-loopback/non-virtual, and owns at least one usable non-APIPA IPv4.
            is_eligible = (
                conn_status == AdapterConnectionStatus.UP
                and not is_loopback
                and not is_virtual
                and bool(usable_ipv4)
            )
            if is_eligible:
                for ip in usable_ipv4:
                    if ip not in candidate_lan_ips:
                        candidate_lan_ips.append(ip)
                    if adapter_type == AdapterType.ETHERNET and ip not in ethernet_candidates:
                        ethernet_candidates.append(ip)
                    elif adapter_type == AdapterType.WIFI and ip not in wifi_candidates:
                        wifi_candidates.append(ip)

            adapters.append(
                NetworkAdapterInfo(
                    adapter_name=name,
                    adapter_description=description,
                    adapter_type=adapter_type,
                    connection_status=conn_status,
                    ipv4_addresses=ipv4_list,
                    ipv6_addresses=ipv6_list,
                    is_loopback=is_loopback,
                    is_virtual=is_virtual,
                    has_apipa_ipv4=adapter_has_apipa,
                    has_ipv6_link_local=adapter_has_ipv6_link_local,
                    is_eligible_lan_candidate=is_eligible,
                )
            )
            if idx is not None:
                seen_indexes.add(idx)
            seen_names.add(name)

        # Synthesize entries for IP-bearing OS interfaces omitted by Get-NetAdapter (e.g., Loopback).
        # Because hardware flags are absent, synthesized interfaces never become eligible LAN candidates.
        for idx, group_rows in ips_by_index.items():
            if idx in seen_indexes:
                continue
            alias = _normalize_text(group_rows[0].get("InterfaceAlias")) or f"Interface {idx}"
            if alias in seen_names:
                continue
            (
                ipv4_list,
                ipv6_list,
                _usable_ipv4,
                adapter_has_apipa,
                adapter_has_ipv6_link_local,
            ) = _evaluate_interface_ips(group_rows)
            if adapter_has_apipa:
                any_apipa_ipv4 = True
            adapter_type, is_loopback, is_virtual = _classify_adapter(
                name=alias,
                description=alias,
                interface_index=idx,
                hardware_interface=False if idx == 1 else None,
                virtual_flag=True if idx != 1 else False,
                ndis_medium="",
                ipv4_list=ipv4_list,
                ipv6_list=ipv6_list,
            )
            adapters.append(
                NetworkAdapterInfo(
                    adapter_name=alias,
                    adapter_description=alias,
                    adapter_type=adapter_type,
                    connection_status=AdapterConnectionStatus.UP,
                    ipv4_addresses=ipv4_list,
                    ipv6_addresses=ipv6_list,
                    is_loopback=is_loopback,
                    is_virtual=is_virtual,
                    has_apipa_ipv4=adapter_has_apipa,
                    has_ipv6_link_local=adapter_has_ipv6_link_local,
                    is_eligible_lan_candidate=False,
                )
            )

        # Prefer wired Ethernet over Wi-Fi when multiple physical LAN adapters are Up because
        # wired links provide lower latency and more stable router DNS forwarding.
        recommended_lan_ipv4 = (
            ethernet_candidates[0]
            if ethernet_candidates
            else (wifi_candidates[0] if wifi_candidates else (candidate_lan_ips[0] if candidate_lan_ips else None))
        )

        # Inspect UDP port 53 and TCP port 53 separately so partial conflicts or permission errors
        # on one protocol stay visible without hiding the other protocol's state.
        udp_diag = _build_port_diagnostics(
            "udp", snapshot.get("udp53"), candidate_lan_ips
        )
        tcp_diag = _build_port_diagnostics(
            "tcp", snapshot.get("tcp53"), candidate_lan_ips
        )
        port_diagnostics = [*udp_diag, *tcp_diag]

        # Inspect Windows `SharedAccess` service status safely; even when `running`, LANShield treats
        # it as a cautionary risk factor rather than assuming it proves an active port 53 bind.
        shared_info = snapshot.get("shared_access")
        shared_status = (
            _map_shared_access_status(shared_info.get("status"))
            if isinstance(shared_info, dict)
            else SharedAccessStatus.UNKNOWN
        )

        warnings: List[str] = []
        remediation: List[str] = []

        # Surface actionable operator warnings and read-only remediation guidance.
        if snapshot.get("adapters_ok") is False:
            warnings.append(
                "Windows network adapter enumeration failed or lacked permissions."
            )
            remediation.append(
                "Verify Windows PowerShell NetAdapter permissions and retry diagnostics."
            )

        if not candidate_lan_ips:
            warnings.append(
                "No active physical Wi-Fi or Ethernet interface with a valid LAN IPv4 address was detected."
            )
            if any_apipa_ipv4:
                warnings.append(
                    "One or more adapters hold an APIPA (169.254.0.0/16) address, indicating missing router DHCP."
                )
            remediation.append(
                "Connect this Windows PC to your Wi-Fi or Ethernet router and verify it receives a private LAN IPv4 address."
            )

        for pdiag in port_diagnostics:
            if pdiag.status == PortAvailabilityStatus.CONFLICT:
                proc_label = (
                    f"{pdiag.process_name} (PID {pdiag.process_id})"
                    if pdiag.process_name and pdiag.process_id is not None
                    else (f"PID {pdiag.process_id}" if pdiag.process_id is not None else "an active process")
                )
                warnings.append(
                    f"{pdiag.protocol.upper()} port 53 conflict on {pdiag.local_address} owned by {proc_label}."
                )
            elif pdiag.status == PortAvailabilityStatus.UNKNOWN:
                warnings.append(
                    f"{pdiag.protocol.upper()} port 53 status is unknown: {pdiag.detail}"
                )

        if shared_status == SharedAccessStatus.RUNNING:
            warnings.append(
                "Windows Internet Connection Sharing (SharedAccess) is currently Running and may occupy or reserve port 53 when Mobile Hotspot/ICS is active."
            )
            remediation.append(
                "If Mobile Hotspot or Internet Connection Sharing is active, turn it off in Windows Settings before binding LAN DNS on port 53 (LANShield does not disable Windows services automatically)."
            )
        elif shared_status == SharedAccessStatus.UNKNOWN:
            warnings.append(
                "Windows SharedAccess service status could not be determined."
            )

        if any(p.status == PortAvailabilityStatus.CONFLICT for p in port_diagnostics):
            remediation.append(
                "Stop the conflicting local DNS service or Mobile Hotspot before starting LANShield's LAN DNS listener on port 53."
            )

        # Deduplicate warning & remediation messages while keeping deterministic display order.
        unique_warnings = list(dict.fromkeys(warnings))
        unique_remediation = list(dict.fromkeys(remediation))

        platform_status = (
            PlatformSupportStatus.INSPECTION_ERROR
            if (
                snapshot.get("adapters_ok") is False
                and any(p.status == PortAvailabilityStatus.UNKNOWN for p in port_diagnostics)
            )
            else PlatformSupportStatus.SUPPORTED_WINDOWS
        )

        return NetworkDiagnosticsResponse(
            platform=self._platform,
            platform_status=platform_status,
            adapters=adapters,
            candidate_lan_ipv4_addresses=candidate_lan_ips,
            recommended_lan_ipv4=recommended_lan_ipv4,
            port_53_diagnostics=port_diagnostics,
            shared_access_status=shared_status,
            warnings=unique_warnings,
            remediation_steps=unique_remediation,
            checked_at=_utc_now(),
        )
