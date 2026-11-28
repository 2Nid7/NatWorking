"""
Network address validation and normalization helpers for LANShield devices.

Provides strict validation for IPv4/IPv6 addresses and MAC addresses, plus
IEEE 802.3 locally-administered address detection to flag randomized MACs.
"""

import ipaddress
import re
from typing import Optional, Tuple

# Matches 12 hexadecimal digits after stripping standard separators (`:`, `-`, `.`)
_HEX_12_PATTERN = re.compile(r"^[0-9a-f]{12}$")


def normalize_and_validate_mac(raw_mac: Optional[str]) -> Optional[str]:
    """
    Validate and normalize a MAC address to lowercase colon format (`aa:bb:cc:dd:ee:ff`).

    Supports `None` or blank strings (returning `None`) because Layer-2 MAC
    addresses are not always visible across routed networks or loopback setups.
    Accepts `:`, `-`, Cisco `.` grouping, or unseparated 12-hex strings.
    """
    if raw_mac is None:
        return None

    stripped = raw_mac.strip().lower()
    if not stripped:
        return None

    # Remove common MAC separators before checking exact 12-hex-character length
    hex_only = re.sub(r"[:\-.]", "", stripped)
    if not _HEX_12_PATTERN.match(hex_only):
        raise ValueError(
            "Invalid MAC address format. Expected 12 hex digits (e.g., aa:bb:cc:dd:ee:ff)."
        )

    # Reassemble into canonical 6-octet colon-delimited lowercase format
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered_mac(normalized_mac: Optional[str]) -> bool:
    """
    Determine whether a normalized MAC address has the Locally Administered bit set.

    Per IEEE 802.3, bit 1 (0x02) of the first octet indicates a locally
    administered / software-assigned MAC address — used by iOS, Android, and
    Windows for Wi-Fi MAC randomization. Randomized MACs should never be treated
    as permanently immutable hardware identifiers.
    """
    if not normalized_mac:
        return False

    first_octet = int(normalized_mac.split(":", 1)[0], 16)
    return bool(first_octet & 0x02)


def normalize_and_validate_ip(raw_ip: str) -> Tuple[str, int]:
    """
    Validate an IPv4 or IPv6 address and return `(normalized_ip, ip_version)`.

    Uses Python's built-in `ipaddress` module to reject malformed inputs and
    normalize compressed IPv6 notation (e.g., `2001:0db8::1` -> `2001:db8::1`).
    """
    if not raw_ip or not raw_ip.strip():
        raise ValueError("IP address cannot be empty.")

    try:
        parsed = ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/IPv6 address: {raw_ip!r}") from exc

    return str(parsed), int(parsed.version)
