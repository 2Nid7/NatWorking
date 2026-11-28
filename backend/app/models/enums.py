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
