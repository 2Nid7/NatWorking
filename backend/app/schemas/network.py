"""
Pydantic response schemas and domain enums for Windows network and port 53
preflight diagnostics (`GET /api/v1/network/diagnostics`).

Used by `NetworkDiagnosticsService` and the `/api/v1/network` API router to
expose structured adapter, IP, port 53, and `SharedAccess` state safely without
exposing raw OS command output or stack traces.
"""

from datetime import datetime
from enum import Enum
from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class AdapterType(str, Enum):
    """Normalized classification of a host network interface."""

    # Physical IEEE 802.11 wireless adapter verified via hardware metadata.
    WIFI = "wifi"
    # Physical IEEE 802.3 wired Ethernet adapter verified via hardware metadata.
    ETHERNET = "ethernet"
    # Software loopback interface (`127.0.0.1` / `::1`).
    LOOPBACK = "loopback"
    # Virtual, Hyper-V, WSL, VPN, Docker, or Wi-Fi Direct software adapter.
    VIRTUAL = "virtual"
    # Any other recognized adapter type that is not loopback or virtual.
    OTHER = "other"


class AdapterConnectionStatus(str, Enum):
    """Operational link status reported by the host operating system."""

    # Adapter link is active and ready to pass traffic.
    UP = "up"
    # Cable unplugged, Wi-Fi disconnected, or interface disabled.
    DISCONNECTED = "disconnected"
    # Connection state could not be determined reliably.
    UNKNOWN = "unknown"


class PortAvailabilityStatus(str, Enum):
    """Availability status of UDP or TCP port 53 on the host."""

    # Port 53 probe succeeded and no conflicting listener was detected.
    AVAILABLE = "available"
    # A listener exists on a non-candidate IP (such as 127.0.0.1 only).
    OCCUPIED = "occupied"
    # A wildcard (0.0.0.0 / ::) or candidate-LAN-IP listener blocks LAN DNS.
    CONFLICT = "conflict"
    # Operating system could not verify port 53 reliably (e.g., permission denied/non-Windows).
    UNKNOWN = "unknown"


class SharedAccessStatus(str, Enum):
    """Lifecycle status of Windows Internet Connection Sharing (`SharedAccess`)."""

    # Service is running and may bind or reserve DNS proxy port 53 for Mobile Hotspot/ICS.
    RUNNING = "running"
    # Service is installed and currently stopped.
    STOPPED = "stopped"
    # Service is transitioning to running.
    START_PENDING = "start_pending"
    # Service is transitioning to stopped.
    STOP_PENDING = "stop_pending"
    # Service is paused.
    PAUSED = "paused"
    # Service could not be found (e.g., stripped Windows image or non-Windows OS).
    NOT_INSTALLED = "not_installed"
    # Status could not be inspected cleanly.
    UNKNOWN = "unknown"


class PlatformSupportStatus(str, Enum):
    """Indicates whether host diagnostics ran on Windows or returned fallback state."""

    # Running natively on Windows with live OS adapter/port inspection.
    SUPPORTED_WINDOWS = "supported_windows"
    # Running on Linux, macOS, or a Docker container where Windows NIC/ICS checks do not apply.
    UNSUPPORTED_PLATFORM = "unsupported_platform"
    # Running on Windows, but OS inspection utility failed, timed out, or denied permission.
    INSPECTION_ERROR = "inspection_error"


class NetworkAdapterInfo(BaseModel):
    """Sanitized summary of a single host network adapter and its IP addresses."""

    adapter_name: str = Field(
        ..., description="Friendly OS interface name (e.g., 'Wi-Fi' or 'Ethernet')."
    )
    adapter_description: str = Field(
        ..., description="Hardware or driver description reported by Windows."
    )
    adapter_type: AdapterType = Field(
        ..., description="Classified interface type (`wifi`, `ethernet`, `loopback`, `virtual`, `other`)."
    )
    connection_status: AdapterConnectionStatus = Field(
        ..., description="Link status (`up`, `disconnected`, `unknown`)."
    )
    ipv4_addresses: List[str] = Field(
        default_factory=list, description="Assigned IPv4 addresses on this interface."
    )
    ipv6_addresses: List[str] = Field(
        default_factory=list, description="Assigned IPv6 addresses on this interface."
    )
    is_loopback: bool = Field(
        default=False, description="True for software loopback interfaces (`127.0.0.1` / `::1`)."
    )
    is_virtual: bool = Field(
        default=False, description="True for virtual switches, VPNs, Docker/WSL, or Wi-Fi Direct adapters."
    )
    has_apipa_ipv4: bool = Field(
        default=False,
        description="True only when the interface holds an IPv4 APIPA (`169.254.0.0/16`) address indicating missing DHCP.",
    )
    has_ipv6_link_local: bool = Field(
        default=False,
        description="True only when the interface holds an IPv6 link-local (`fe80::/10`) address (normal on dual-stack Windows hosts).",
    )
    is_eligible_lan_candidate: bool = Field(
        default=False,
        description="True only for active physical LAN/Wi-Fi adapters holding a usable private/routable IPv4.",
    )


class PortDiagnosticInfo(BaseModel):
    """Inspection result for a single DNS protocol (`udp` or `tcp`) on port 53."""

    protocol: Literal["udp", "tcp"] = Field(
        ..., description="Transport protocol inspected (`udp` or `tcp`)."
    )
    port: int = Field(
        default=53, ge=1, le=65535, description="Standard DNS service port (`53`)."
    )
    status: PortAvailabilityStatus = Field(
        ..., description="Port 53 status (`available`, `occupied`, `conflict`, `unknown`)."
    )
    local_address: Optional[str] = Field(
        default=None, description="Local IP address currently bound, if any."
    )
    is_wildcard: bool = Field(
        default=False, description="True when bound to wildcard `0.0.0.0` or `::`."
    )
    affects_candidate_lan_ips: bool = Field(
        default=False,
        description="True if this listener conflicts with binding DNS to an eligible LAN IPv4.",
    )
    process_id: Optional[int] = Field(
        default=None, description="Owning OS process ID when safely retrievable."
    )
    process_name: Optional[str] = Field(
        default=None, description="Owning OS process name when safely retrievable."
    )
    detail: Optional[str] = Field(
        default=None, description="Human-readable explanation or safe diagnostic note."
    )


class NetworkDiagnosticsResponse(BaseModel):
    """Complete read-only Windows network and DNS preflight diagnostic report."""

    platform: str = Field(
        ..., description="Python `sys.platform` identifier (e.g., `win32` or `linux`)."
    )
    platform_status: PlatformSupportStatus = Field(
        ..., description="Whether Windows inspection completed, hit an error, or ran on non-Windows."
    )
    adapters: List[NetworkAdapterInfo] = Field(
        default_factory=list, description="Inspected host network adapters."
    )
    candidate_lan_ipv4_addresses: List[str] = Field(
        default_factory=list,
        description="Usable LAN IPv4 addresses on active physical Wi-Fi/Ethernet interfaces.",
    )
    recommended_lan_ipv4: Optional[str] = Field(
        default=None,
        description="Primary recommended IPv4 for router DNS configuration, if one is eligible.",
    )
    port_53_diagnostics: List[PortDiagnosticInfo] = Field(
        default_factory=list,
        description="Separate UDP and TCP port 53 availability/conflict checks.",
    )
    shared_access_status: SharedAccessStatus = Field(
        default=SharedAccessStatus.UNKNOWN,
        description="Status of Windows `SharedAccess` (Internet Connection Sharing) service.",
    )
    warnings: List[str] = Field(
        default_factory=list,
        description="Actionable diagnostic warnings detected on the host.",
    )
    remediation_steps: List[str] = Field(
        default_factory=list,
        description="Safe user-guided remediation instructions (never applied automatically).",
    )
    checked_at: datetime = Field(
        ..., description="Timezone-aware UTC timestamp when diagnostics were collected."
    )
