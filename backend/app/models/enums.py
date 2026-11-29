"""
Enumerated domain types for Device Management models and validation.
"""

from enum import Enum


class DeviceType(str, Enum):
    """Supported device categories for LAN inventory and policy grouping."""

    BROWSER_PC = "browser_pc"
    MOBILE = "mobile"
    SMART_TV = "smart_tv"
    IOT = "iot"
    ROUTER = "router"
    GAMING_CONSOLE = "gaming_console"
    OTHER = "other"
    UNKNOWN = "unknown"


class RegistrationSource(str, Enum):
    """How a device or IP address record was created or observed."""

    MANUAL = "manual"
    PIHOLE_NETWORK = "pihole_network"
    DHCP_LEASE = "dhcp_lease"
    ROUTER_API = "router_api"
    LINUX_ARP = "linux_arp"


class DeviceStatus(str, Enum):
    """Operational lifecycle status of a registered or discovered device."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    OFFLINE = "offline"
    ARCHIVED = "archived"


class FilteringMode(str, Enum):
    """
    Per-device filtering preference stored as configuration metadata.

    Note: In Step 9.2 this field stores configuration intent only; actual
    Pi-hole group policy enforcement will be wired in a later stage.
    """

    DEFAULT = "default"
    STRICT = "strict"
    BYPASS = "bypass"
    CUSTOM = "custom"


class AttributionStatus(str, Enum):
    """Outcome of attributing a DNS query client IP to a registered device."""

    # Exactly one active or historical DeviceIP ownership window matched.
    ATTRIBUTED = "attributed"
    # Client IP had no registered owner at the query timestamp (or missing/invalid IP).
    UNREGISTERED = "unregistered"
    # Multiple registered devices had overlapping ownership windows at query time.
    AMBIGUOUS = "ambiguous"
    # Query came from configured loopback or shared NAT/Docker gateway infrastructure.
    INFRASTRUCTURE_SHARED = "infrastructure_shared"
