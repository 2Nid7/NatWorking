"""
Domain-level exceptions raised by `DeviceService`.

Using explicit domain exceptions keeps business logic decoupled from HTTP
status codes so `DeviceService` can be reused by REST endpoints, CLI tools,
or background workers alike.
"""


class DeviceServiceError(Exception):
    """Base exception for all device management service errors."""


class DeviceValidationError(DeviceServiceError):
    """Raised when device metadata, MAC, IP, or query parameters are invalid."""


class DeviceNotFoundError(DeviceServiceError):
    """Raised when a requested device UUID or active IP association does not exist."""


class DuplicateDeviceConflictError(DeviceServiceError):
    """Raised when a MAC address or active IP conflicts with another device."""
